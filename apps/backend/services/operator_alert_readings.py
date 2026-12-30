# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""How each thing the operator alerts watch is right now.

The judgments are the ones the pages show: ``services.admin_disk_service`` for
the volumes, ``services.admin_health_checks`` for the backup and the audit
export. Only lateness has its own rule, ``operator_alert_rules.judge_schedule``.

A volume that cannot be read is bad, as on the disk page. Anything else that
cannot be read is unknown, one source at a time: a volume that hangs does not
keep a missing backup from being told.
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Final, TypeVar, cast

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import audit_export_url, demo_read_only
from models.task_run import TaskRun
from schemas.admin_ops import AdminDiskItem, HealthComponent
from services.admin_disk_service import read_volumes
from services.admin_health_checks import (
    AUDIT_EXPORT_BEAT_ENTRY_NAME,
    BACKUP_BEAT_ENTRY_NAME,
    backup_due,
    judge_backup,
    probe_audit_export,
    read_backup_facts,
)
from services.admin_task_service import (
    _queue_of,
    _time_limit,
    longest_time_limit,
    read_last_runs,
)
from services.beat_schedule import beat_schedule, is_crontab, period_of, previous_fire
from services.beat_state import BeatState, read_beat_state
from services.bounded_reads import DatabaseReads, blocking_read
from services.operator_alert_rules import (
    AUDIT_EXPORT,
    BACKUP,
    CLOCK_SLACK,
    GOOD,
    SOURCE_MATCH,
    UNKNOWN,
    Group,
    Reading,
    ScheduleFacts,
    allowance_for,
    disk_subject,
    judge_schedule,
    task_subject,
)
from services.source_match_pause import read_paused
from services.source_match_registration import engine_matches, live_registration
from services.task_run_recorder import task_run_retention_days

log = structlog.get_logger("services.operator_alerts")

T = TypeVar("T")

#: This check's own beat entry. It runs now, so it is never late.
OPERATOR_ALERT_BEAT_ENTRY_NAME: Final = "operator-alert-check-five-minutely"
#: One database read may take this long, and all of them together this long.
DATABASE_READ_SECONDS: Final = 10.0
DATABASE_TOTAL_SECONDS: Final = 40.0
_BEAT_READ_SECONDS: Final = 5.0
_PAUSE_READ_SECONDS: Final = 5.0
#: How long past its time limit a retry of the backup may still be on its way.
#: A ``retrying`` row can stay the last one for ever.
_RETRY_WAIT: Final = timedelta(hours=1)
_NOT_READ: Final = frozenset({"backup.unreadable", "probe.unreadable"})
_VOLUMES: Final = ("workspace", "trivy_db", "root_fs")


@dataclass(frozen=True)
class Checked:
    #: Every subject that is watched on this installation and could be read.
    readings: dict[str, Reading] = field(default_factory=dict)
    #: The groups whose subjects could not even be listed.
    unread: frozenset[Group] = frozenset()
    #: False when the last restore could not be read.
    restore_known: bool = True
    restored_at: datetime | None = None


def in_kubernetes() -> bool:
    """Kubernetes sets this in every container it starts."""
    return bool(os.getenv("KUBERNETES_SERVICE_HOST"))


# ---------------------------------------------------------------------------
# Facts to readings
# ---------------------------------------------------------------------------


def disk_readings(volumes: list[AdminDiskItem], *, kubernetes: bool) -> dict[str, Reading]:
    """Redis is left out: when it is full or gone, no notice gets anywhere."""
    found: dict[str, Reading] = {}
    for volume in volumes:
        # Every pod sees the root filesystem of the node it runs on, so the
        # value would change with the pod that happens to take the check.
        if volume.name not in _VOLUMES or (kubernetes and volume.name == "root_fs"):
            continue
        reading = GOOD
        # Also one that did not answer in time: a hung mount stops the work as
        # surely as a missing one. A single slow answer does not last long
        # enough to be told.
        if volume.error is not None:
            reading = Reading("bad", "critical", unreadable=True)
        elif volume.status != "ok":
            reading = Reading(
                "bad",
                "critical" if volume.status == "down" else "warning",
                used_pct=volume.used_pct,
            )
        found[disk_subject(volume.name)] = reading
    return found


def reading_of(component: HealthComponent) -> Reading:
    if component.detail_code in _NOT_READ:
        return UNKNOWN
    return GOOD if component.status == "ok" else Reading("bad")


def backup_in_progress(run: TaskRun | None, limit: timedelta, now: datetime) -> bool:
    if run is None:
        return False
    if run.outcome is None:
        return now - run.started_at <= limit + CLOCK_SLACK
    return run.outcome == "retrying" and now - run.started_at <= limit + _RETRY_WAIT


def watched_entries() -> dict[str, Mapping[str, Any]]:
    """The beat entries whose lateness is told.

    Not those of the scan and engine queues: one may wait behind several scans
    for hours with nothing wrong. Not the backup and the export, which have
    readings of their own.
    """
    from tasks.celery_app import _DEFAULT_QUEUE, _SECURITY_CHECK_QUEUE

    elsewhere = {
        BACKUP_BEAT_ENTRY_NAME,
        AUDIT_EXPORT_BEAT_ENTRY_NAME,
        OPERATOR_ALERT_BEAT_ENTRY_NAME,
    }
    return {
        name: entry
        for name, entry in beat_schedule().items()
        if name not in elsewhere
        and _queue_of(entry) in (_DEFAULT_QUEUE, _SECURITY_CHECK_QUEUE)
    }


def task_readings(
    last_runs: Mapping[str, TaskRun],
    beat: BeatState | None,
    now: datetime,
    *,
    restore_known: bool,
    restored_at: datetime | None,
) -> dict[str, Reading]:
    found: dict[str, Reading] = {}
    retention = timedelta(days=task_run_retention_days())
    for name, entry in watched_entries().items():
        schedule = entry["schedule"]
        period = period_of(schedule, now)
        if period is None:
            continue
        allowance = allowance_for(period, longest_time_limit(_queue_of(entry)))
        crontab = is_crontab(schedule)
        run = last_runs.get(name)
        verdict = judge_schedule(
            ScheduleFacts(
                period=period,
                crontab_due=previous_fire(schedule, now - allowance) if crontab else None,
                is_crontab=crontab,
                allowance=allowance,
                last_started_at=run.started_at if run else None,
                beat_started_at=beat.started_at if beat else None,
                restore_known=restore_known,
                restored_at=restored_at,
                retention=retention,
            ),
            now,
        )
        found[task_subject(name)] = Reading(verdict)
    return found


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------


async def _try(what: str, read: Callable[[], Awaitable[T]]) -> T | None:
    try:
        return await read()
    except SoftTimeLimitExceeded:
        raise
    except Exception as exc:  # noqa: BLE001 - one source must not stop the others
        log.warning("operator_alerts.read_failed", source=what, error_type=type(exc).__name__)
        return None


async def _matched_generation(session: AsyncSession) -> int:
    """The generation scans are matched under now; 0 for none."""
    if demo_read_only() or not engine_matches():
        return 0
    row = await live_registration(session)
    return row.generation if row is not None and row.enabled else 0


async def _match_reading(generation: int) -> Reading:
    paused = await _try(
        "source_match_pause",
        lambda: blocking_read(
            "operator_alerts.source_match_pause",
            lambda: read_paused(generation),
            seconds=_PAUSE_READ_SECONDS,
        ),
    )
    if paused is None:
        return UNKNOWN
    return Reading("bad") if paused else GOOD


async def read_all(now: datetime) -> Checked:
    """Every reading, within a minute whatever hangs."""
    readings: dict[str, Reading] = {}
    unread: set[Group] = set()

    volumes = await _try("disk", read_volumes)
    if volumes is None:
        unread.add("disk")
    else:
        readings |= disk_readings(volumes, kubernetes=in_kubernetes())

    beat = await _try(
        "beat",
        lambda: blocking_read("operator_alerts.beat", read_beat_state, seconds=_BEAT_READ_SECONDS),
    )
    destination = audit_export_url()

    async with DatabaseReads(
        each=DATABASE_READ_SECONDS, total=DATABASE_TOTAL_SECONDS
    ) as database:
        facts = await _try("backup", lambda: database.read(read_backup_facts))
        restored_at = facts.restored_at if facts else None
        last_runs = await _try(
            "task_runs",
            lambda: database.read(
                lambda session: read_last_runs(
                    session, [BACKUP_BEAT_ENTRY_NAME, *watched_entries()]
                )
            ),
        )
        # Without the runs, whether one is in progress is not known either.
        if facts is None or last_runs is None or backup_in_progress(
            last_runs.get(BACKUP_BEAT_ENTRY_NAME), _backup_limit(), now
        ):
            readings[BACKUP] = UNKNOWN
        else:
            readings[BACKUP] = reading_of(judge_backup(facts, backup_due(facts.now)))
        if last_runs is None:
            unread.add("tasks")
        else:
            readings |= task_readings(
                last_runs,
                beat,
                now,
                restore_known=facts is not None,
                restored_at=restored_at,
            )
        if destination is not None:
            started = beat.started_at if beat else None

            async def export(session: AsyncSession) -> HealthComponent:
                return await probe_audit_export(
                    session, destination=destination, beat_started_at=started
                )

            component = await _try("audit_export", lambda: database.read(export))
            readings[AUDIT_EXPORT] = UNKNOWN if component is None else reading_of(component)
        generation = await _try("source_match", lambda: database.read(_matched_generation))

    if generation is None:
        unread.add("source_match")
    elif generation:
        readings[SOURCE_MATCH] = await _match_reading(generation)
    return Checked(readings, frozenset(unread), facts is not None, restored_at)


def _backup_limit() -> timedelta:
    return _time_limit(cast(str, beat_schedule()[BACKUP_BEAT_ENTRY_NAME]["task"]))


__all__ = [
    "OPERATOR_ALERT_BEAT_ENTRY_NAME",
    "Checked",
    "backup_in_progress",
    "disk_readings",
    "in_kubernetes",
    "read_all",
    "reading_of",
    "task_readings",
    "watched_entries",
]
