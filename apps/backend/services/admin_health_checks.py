# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The health components that answer "has something stopped without saying?".

Each probe reads facts and hands them to a pure judgment, so the judgments can
be walked in tests without a broken installation. What could not be read is
``degraded`` with an "unknown" code and no value: never healthy, never zero.
No response carries an exception message, a destination address or a host;
only the exception's type.

No threshold here is new. Beat's state is the scheduled-tasks screen's,
lateness uses ``services.task_health.grace_for``, and queue backlog uses the
queue alert's thresholds.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal

import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import (
    audit_export_lag_seconds,
    audit_export_url,
    queue_backlog_alert_default_queue_threshold,
    queue_backlog_alert_scan_queue_threshold,
    queue_backlog_alert_security_check_queue_threshold,
    scan_container_engine,
    scan_engine,
    scan_hard_time_limit_seconds,
)
from core.readiness import check_schema_readiness
from models import AuditLog, Organization, Scan
from models.audit_export import AuditExportCursor
from schemas.admin_ops import HealthComponent, HealthStatus
from services.admin_task_service import current_beat_status
from services.beat_schedule import beat_schedule, period_of, previous_fire
from services.metrics_service import read_queue_lengths
from services.task_health import grace_for

log = structlog.get_logger("admin.health.checks")

ComponentName = Literal[
    "postgres",
    "redis",
    "celery",
    "disk",
    "active_scans",
    "last_24h_errors",
    "vulnerability_rematch",
    "gate_verdict_repost",
    "beat",
    "backup",
    "audit_export",
    "migrations",
    "queues",
    "engine",
]

BACKUP_BEAT_ENTRY_NAME: Final = "daily-auto-backup"
AUDIT_EXPORT_BEAT_ENTRY_NAME: Final = "audit-export-every-five-minutes"
#: Audit rows counted before the answer is "more than this".
PENDING_COUNT_CAP: Final = 10_000
_CLOCK_SLACK: Final = timedelta(seconds=60)


def _component(
    name: ComponentName,
    status: HealthStatus,
    code: str,
    detail: str,
    *,
    params: dict[str, str | int | float] | None = None,
    value: int | None = None,
) -> HealthComponent:
    return HealthComponent(
        name=name,
        status=status,
        detail=detail,
        detail_code=code,
        detail_params=params,
        value=value,
    )


def unreadable(name: ComponentName, exc: BaseException) -> HealthComponent:
    """The probe could not tell. Only the exception's type leaves."""
    error = type(exc).__name__
    return _component(
        name,
        "degraded",
        "probe.unreadable",
        f"Could not be read ({error})",
        params={"error": error},
    )


def _minutes(delta: timedelta) -> int:
    return max(int(delta.total_seconds() // 60), 0)


# ---------------------------------------------------------------------------
# beat
# ---------------------------------------------------------------------------


def judge_beat(*, state: str, published_at: datetime | None, now: datetime) -> HealthComponent:
    """Word the scheduled-tasks screen's judgment (``beat_state_of``) of beat."""
    if state == "started":
        return _component("beat", "ok", "beat.starting", "Beat started; nothing was due yet")
    if published_at is None or state == "unknown":
        return _component(
            "beat",
            "degraded",
            "beat.no_record",
            "No publish is recorded, so whether beat runs is not known",
        )
    minutes = _minutes(now - published_at)
    params: dict[str, str | int | float] = {"count": minutes}
    if state == "stale":
        return _component(
            "beat",
            "down",
            "beat.stopped",
            f"Beat has not published for {minutes} min, so scheduled tasks are not running",
            params=params,
            value=minutes,
        )
    return _component(
        "beat",
        "ok",
        "beat.ok",
        f"Last publish {minutes} min ago",
        params=params,
        value=minutes,
    )


def probe_beat() -> HealthComponent:
    now = datetime.now(UTC)
    status = current_beat_status(now)
    if status is None:
        return _component("beat", "degraded", "beat.unreadable", "Redis could not be read")
    return judge_beat(state=status.state, published_at=status.last_published_at, now=now)


# ---------------------------------------------------------------------------
# backup
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BackupFacts:
    now: datetime
    #: When this installation was set up.
    installed_at: datetime | None
    #: Latest automatic backup that finished, and that failed.
    completed_at: datetime | None
    failed_at: datetime | None
    #: Latest restore of any backup.
    restored_at: datetime | None


def backup_due(now: datetime) -> datetime | None:
    """The latest scheduled backup time whose grace period has passed."""
    entry = beat_schedule().get(BACKUP_BEAT_ENTRY_NAME)
    if entry is None:
        return None
    period = period_of(entry["schedule"], now)
    if period is None:
        return None
    return previous_fire(entry["schedule"], now - grace_for(period))


def judge_backup(facts: BackupFacts, due: datetime | None) -> HealthComponent:
    completed = facts.completed_at
    hours = None if completed is None else _minutes(facts.now - completed) // 60
    params: dict[str, str | int | float] | None = None if hours is None else {"count": hours}

    def answer(status: HealthStatus, code: str, detail: str) -> HealthComponent:
        return _component("backup", status, code, detail, params=params, value=hours)

    failed = facts.failed_at
    if (
        failed is not None
        and (completed is None or failed > completed)
        and (facts.restored_at is None or failed > facts.restored_at)
    ):
        return answer(
            "degraded",
            "backup.failed",
            "The last automatic backup failed, after the last one that finished",
        )
    if due is None:
        return answer("degraded", "backup.unreadable", "The backup schedule could not be read")
    if completed is not None and completed >= due - _CLOCK_SLACK:
        return answer("ok", "backup.ok", f"Last automatic backup finished {hours} h ago")
    # A restored database has no record of the backup it came from: that row
    # is written after the dump.
    if facts.restored_at is not None and facts.restored_at >= due:
        return answer(
            "ok", "backup.after_restore", "Restored; no automatic backup has been due since"
        )
    if facts.installed_at is None or facts.installed_at >= due:
        return answer(
            "ok", "backup.not_due_yet", "The first automatic backup has not been due yet"
        )
    if completed is None:
        return answer(
            "degraded", "backup.none_recorded", "No finished automatic backup is recorded"
        )
    return answer(
        "degraded",
        "backup.overdue",
        f"The scheduled backup did not finish; the last one was {hours} h ago",
    )


async def read_backup_facts(session: AsyncSession) -> BackupFacts:
    """One aggregate over the ``backups`` audit rows, through the
    ``target_table`` index: a handful a day, however large the log is."""
    auto = AuditLog.diff["kind"].astext == "auto"
    completed = AuditLog.action == "backup.completed"
    failed = AuditLog.action == "backup.failed"
    restored = AuditLog.action == "backup.restored"
    row = (
        await session.execute(
            select(
                func.now(),
                func.max(AuditLog.created_at).filter(completed, auto),
                func.max(AuditLog.created_at).filter(failed, auto),
                func.max(AuditLog.created_at).filter(restored),
            ).where(AuditLog.target_table == "backups")
        )
    ).one()
    installed = await session.scalar(select(func.min(Organization.created_at)))
    return BackupFacts(
        now=row[0],
        installed_at=installed,
        completed_at=row[1],
        failed_at=row[2],
        restored_at=row[3],
    )


async def probe_backup(session: AsyncSession) -> HealthComponent:
    facts = await read_backup_facts(session)
    return judge_backup(facts, backup_due(facts.now))


# ---------------------------------------------------------------------------
# audit export
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExportFacts:
    now: datetime
    has_cursor: bool
    last_run_at: datetime | None
    #: When the position last moved (the cursor's creation if it never has).
    advanced_at: datetime | None
    #: Rows after the position, at most ``PENDING_COUNT_CAP + 1``.
    pending: int
    oldest_pending_at: datetime | None
    beat_started_at: datetime | None


def export_window() -> timedelta:
    """How long the five-minute export may be silent: one period and its grace."""
    entry = beat_schedule().get(AUDIT_EXPORT_BEAT_ENTRY_NAME)
    period = (
        period_of(entry["schedule"], datetime.now(UTC)) if entry else None
    ) or timedelta(minutes=5)
    return period + grace_for(period)


def judge_export(facts: ExportFacts, *, window: timedelta, lag: timedelta) -> HealthComponent:
    pending = min(facts.pending, PENDING_COUNT_CAP)
    just_started = (
        facts.beat_started_at is not None and facts.now - facts.beat_started_at <= window
    )

    def answer(status: HealthStatus, code: str, detail: str) -> HealthComponent:
        return _component(
            "audit_export",
            status,
            code,
            detail,
            params={"count": pending},
            value=pending if facts.has_cursor else None,
        )

    if not facts.has_cursor or facts.last_run_at is None or facts.now - facts.last_run_at > window:
        if just_started:
            return answer(
                "ok", "audit_export.waiting_first_run", "Beat just started; no run was due yet"
            )
        if not facts.has_cursor or facts.last_run_at is None:
            return answer(
                "degraded", "audit_export.never_ran", "No export run to this destination yet"
            )
        return answer(
            "degraded", "audit_export.stale_run", "The export has not run for too long"
        )
    if (
        facts.oldest_pending_at is not None
        and facts.now - facts.oldest_pending_at > window + lag
        and (facts.advanced_at is None or facts.now - facts.advanced_at > window)
    ):
        return answer(
            "degraded",
            "audit_export.stuck",
            "Audit rows are waiting and the export position is not moving",
        )
    if facts.pending > PENDING_COUNT_CAP:
        return answer(
            "ok", "audit_export.behind_capped", f"Sending; more than {pending} rows waiting"
        )
    return answer("ok", "audit_export.ok", f"{pending} rows waiting")


async def read_export_facts(session: AsyncSession, *, destination: str) -> ExportFacts:
    now = (await session.execute(select(func.now()))).scalar_one()
    cursor = await session.scalar(
        select(AuditExportCursor).where(AuditExportCursor.destination == destination)
    )
    pending, oldest = 0, None
    if cursor is not None:
        after: list[Any] = []
        if cursor.last_created_at is not None and cursor.last_id is not None:
            # ``>=`` first, so the created_at index bounds the scan.
            after = [
                AuditLog.created_at >= cursor.last_created_at,
                (AuditLog.created_at > cursor.last_created_at) | (AuditLog.id > cursor.last_id),
            ]
        oldest = await session.scalar(
            select(AuditLog.created_at).where(*after).order_by(AuditLog.created_at).limit(1)
        )
        if oldest is not None:
            capped = select(AuditLog.id).where(*after).limit(PENDING_COUNT_CAP + 1).subquery()
            pending = int(await session.scalar(select(func.count()).select_from(capped)) or 0)
    try:
        status = await asyncio.to_thread(current_beat_status, now)
    except Exception as exc:  # noqa: BLE001 - only softens a verdict
        log.warning("admin.health.beat_start_unreadable", error_type=type(exc).__name__)
        status = None
    return ExportFacts(
        now=now,
        has_cursor=cursor is not None,
        last_run_at=cursor.last_run_at if cursor else None,
        advanced_at=cursor.updated_at if cursor else None,
        pending=pending,
        oldest_pending_at=oldest,
        beat_started_at=status.started_at if status else None,
    )


async def probe_audit_export(session: AsyncSession) -> HealthComponent:
    destination = audit_export_url()
    assert destination is not None  # the caller asks only when it is set
    facts = await read_export_facts(session, destination=destination)
    return judge_export(
        facts, window=export_window(), lag=timedelta(seconds=audit_export_lag_seconds())
    )


# ---------------------------------------------------------------------------
# migrations
# ---------------------------------------------------------------------------


async def probe_migrations(session: AsyncSession) -> HealthComponent:
    result = await check_schema_readiness(session)
    if result.error is not None:
        return _component(
            "migrations",
            "degraded",
            "migrations.unknown",
            "The schema revision could not be read",
        )
    current = ", ".join(result.current) or "-"
    expected = ", ".join(result.expected) or "-"
    params: dict[str, str | int | float] = {"current": current, "expected": expected}
    if result.ready:
        return _component(
            "migrations",
            "ok",
            "migrations.at_head",
            f"Schema at revision {current}",
            params=params,
        )
    return _component(
        "migrations",
        "down",
        "migrations.behind",
        f"Schema at revision {current}, this release expects {expected}",
        params=params,
    )


# ---------------------------------------------------------------------------
# queues and the engine queue
# ---------------------------------------------------------------------------


def probe_queues() -> HealthComponent:
    """Messages waiting per queue, against the queue alert's thresholds.

    One reading cannot tell a backlog that drains from one that does not, so
    a queue over its threshold reads as backlogged either way.
    """
    from tasks.celery_app import _DEFAULT_QUEUE, _SCAN_QUEUE, _SECURITY_CHECK_QUEUE

    default_queue = _DEFAULT_QUEUE
    thresholds = {
        _SCAN_QUEUE: queue_backlog_alert_scan_queue_threshold(),
        default_queue: queue_backlog_alert_default_queue_threshold(),
        _SECURITY_CHECK_QUEUE: queue_backlog_alert_security_check_queue_threshold(),
    }
    try:
        lengths = read_queue_lengths(list(thresholds))
    except Exception as exc:  # noqa: BLE001 - unreadable, not empty
        log.warning("admin.health.queues_failed", error_type=type(exc).__name__)
        return _component(
            "queues", "degraded", "queues.unreadable", "The queues could not be read"
        )
    scan = lengths[_SCAN_QUEUE]
    default = lengths[default_queue]
    security_check = lengths[_SECURITY_CHECK_QUEUE]
    params: dict[str, str | int | float] = {
        "scan": scan,
        "default": default,
        "security_check": security_check,
    }
    said = f"Waiting: scan {scan}, default {default}, security checks {security_check}"
    # A threshold of 0 would call an empty queue backlogged.
    over = any(lengths[q] >= max(limit, 1) for q, limit in thresholds.items())
    return _component(
        "queues",
        "degraded" if over else "ok",
        "queues.backlog" if over else "queues.waiting",
        said,
        params=params,
        value=scan + default + security_check,
    )


def engine_in_use() -> bool:
    return "bomlens" in (scan_engine(), scan_container_engine())


def judge_engine(*, waiting: int, oldest_seconds: int) -> HealthComponent:
    """The engine worker answers no control command, so only its queue speaks.

    Messages that have waited longer than the longest a scan may run mean no
    slot is coming free.
    """
    params: dict[str, str | int | float] = {"count": waiting}

    def answer(status: HealthStatus, code: str, detail: str) -> HealthComponent:
        return _component("engine", status, code, detail, params=params, value=waiting)

    if waiting and oldest_seconds > scan_hard_time_limit_seconds():
        return answer(
            "degraded",
            "engine.not_picked_up",
            f"{waiting} waiting, longer than a scan may run. Check the engine worker",
        )
    if waiting >= max(queue_backlog_alert_scan_queue_threshold(), 1):
        return answer("degraded", "engine.backlog", f"{waiting} waiting for the engine worker")
    return answer("ok", "engine.waiting", f"{waiting} waiting for the engine worker")


async def probe_engine(session: AsyncSession) -> HealthComponent:
    from tasks.celery_app import _ENGINE_QUEUE

    try:
        waiting = (await asyncio.to_thread(read_queue_lengths, [_ENGINE_QUEUE]))[_ENGINE_QUEUE]
    except Exception as exc:  # noqa: BLE001 - unreadable, not empty
        log.warning("admin.health.engine_failed", error_type=type(exc).__name__)
        return _component(
            "engine", "degraded", "engine.unreadable", "The engine queue could not be read"
        )
    kinds = [
        kind
        for kind, engine in (("source", scan_engine()), ("container", scan_container_engine()))
        if engine == "bomlens"
    ]
    oldest = 0
    if waiting:
        oldest = int(
            await session.scalar(
                select(func.max(func.extract("epoch", func.now() - Scan.created_at))).where(
                    Scan.status == "queued", Scan.kind.in_(kinds)
                )
            )
            or 0
        )
    return judge_engine(waiting=waiting, oldest_seconds=oldest)


__all__ = [
    "PENDING_COUNT_CAP",
    "BackupFacts",
    "ComponentName",
    "ExportFacts",
    "backup_due",
    "engine_in_use",
    "export_window",
    "judge_backup",
    "judge_beat",
    "judge_engine",
    "judge_export",
    "probe_audit_export",
    "probe_backup",
    "probe_beat",
    "probe_engine",
    "probe_migrations",
    "probe_queues",
    "read_backup_facts",
    "read_export_facts",
    "unreadable",
]
