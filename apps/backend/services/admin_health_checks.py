# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The health components that answer "has something stopped without saying?".

The facts are read by ``services.admin_health_service`` (Redis, the workers) or
by a ``read_*`` function here (the database) and handed to a pure judgment, so
the judgments can be walked in tests without a broken installation. What could
not be read is ``degraded`` with an "unknown" code and no value: never healthy,
never zero.
No response carries an exception message, a destination address or a host;
only the exception's type.

No threshold here is new. Beat's state is the scheduled-tasks screen's,
lateness uses ``services.task_health.grace_for``, and queue backlog uses the
queue alert's thresholds.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import (
    audit_export_lag_seconds,
    queue_backlog_alert_default_queue_threshold,
    queue_backlog_alert_scan_queue_threshold,
    queue_backlog_alert_security_check_queue_threshold,
    scan_container_engine,
    scan_engine,
    scan_hard_time_limit_seconds,
)
from core.plural import count_noun
from core.readiness import ReadinessResult, check_schema_readiness, known_revisions
from models import AuditLog, Organization, Scan
from models.audit_export import AuditExportCursor
from models.task_run import TaskRun
from schemas.admin_ops import HealthComponent, HealthStatus
from schemas.admin_tasks import BeatStatusOut
from services.beat_schedule import beat_schedule, period_of, previous_fire
from services.task_health import grace_for

ComponentName = Literal[
    "postgres",
    "redis",
    "celery",
    "worker_build",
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
#: Components with a sentence of their own for "could not be read".
_OWN_UNREADABLE: Final = {
    "beat": "Redis could not be read, so beat's state is not known",
    "queues": "The queues could not be read",
    "engine": "The engine queue could not be read",
}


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
    if name in _OWN_UNREADABLE:
        return _component(name, "degraded", f"{name}.unreadable", _OWN_UNREADABLE[name])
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


def judge_beat(beat: BeatStatusOut, now: datetime) -> HealthComponent:
    """Word the scheduled-tasks screen's judgment (``beat_state_of``) of beat."""
    if beat.state == "started":
        return _component("beat", "ok", "beat.starting", "Beat started; nothing was due yet")
    if beat.state == "stale" and beat.last_published_at is None:
        return _component(
            "beat",
            "down",
            "beat.never_published",
            "Beat started but has published nothing, so scheduled tasks are not running",
        )
    if beat.last_published_at is None or beat.state == "unknown":
        return _component(
            "beat",
            "degraded",
            "beat.no_record",
            "No publish is recorded, so whether beat runs is not known",
        )
    minutes = _minutes(now - beat.last_published_at)
    params: dict[str, str | int | float] = {"count": minutes}
    if beat.state == "stale":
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


# ---------------------------------------------------------------------------
# workers
# ---------------------------------------------------------------------------


def workers_should_have_run(beat: BeatStatusOut | None, now: datetime) -> bool:
    """Whether beat has been publishing long enough that a run must have started."""
    return (
        beat is not None
        and beat.state == "ok"
        and beat.started_at is not None
        and now - beat.started_at > timedelta(seconds=beat.stale_after_seconds)
    )


async def read_ran_recently(session: AsyncSession, seconds: int) -> bool:
    """Whether a worker other than the engine's started a run in ``seconds``."""
    from tasks.celery_app import _ENGINE_TASK_NAMES

    return bool(
        await session.scalar(
            select(
                select(TaskRun.id)
                .where(
                    TaskRun.started_at > func.now() - timedelta(seconds=seconds),
                    TaskRun.task_name.not_in(_ENGINE_TASK_NAMES),
                )
                .exists()
            )
        )
    )


def judge_workers(
    replies: Mapping[str, list[dict[str, Any]]],
    *,
    needed: list[str],
    waiting: int | None,
    idle_minutes: int | None,
) -> HealthComponent:
    """Which of the ``needed`` queues a worker that answered consumes.

    A busy worker may not answer in time, so silence alone is not "stopped".
    With messages ``waiting``, or beat publishing while no run has started for
    ``idle_minutes``, it is. ``None`` is evidence that could not be read, or is
    not there.
    """

    def answer(
        status: HealthStatus,
        code: str,
        detail: str,
        params: dict[str, str | int | float] | None = None,
    ) -> HealthComponent:
        return _component(
            "celery", status, code, detail, params=params, value=len(replies) or None
        )

    if not replies:
        if waiting:
            return answer(
                "down",
                "celery.stopped_waiting",
                f"No worker answered and {count_noun(waiting, 'message')} waiting. "
                "Check the worker containers",
                {"count": waiting},
            )
        if idle_minutes is not None:
            return answer(
                "down",
                "celery.stopped_idle",
                "No worker answered, and no task has started for "
                f"{idle_minutes} min although beat publishes. Check the worker containers",
                {"count": idle_minutes},
            )
        return answer("degraded", "celery.no_reply", "No worker answered in time")
    consumed = {str(queue["name"]) for queues in replies.values() for queue in queues}
    missing = ", ".join(queue for queue in needed if queue not in consumed)
    if missing:
        return answer(
            "degraded",
            "celery.queues_unconsumed",
            f"None of the workers that answered consumes: {missing}",
            {"queues": missing},
        )
    return answer(
        "ok",
        "celery.workers_responded",
        f"{count_noun(len(replies), 'worker')} responded",
        {"count": len(replies)},
    )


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
    #: Latest restore of any backup that replaced the database.
    restored_at: datetime | None


#: Stages of ``tasks.backup`` that come after the database was replaced, so a
#: restore that failed in one still left another day's rows. ``psql_restore``
#: is not one: it runs in one transaction, which a failure rolls back.
RESTORE_STAGES_AFTER_DATABASE: Final = ("workspace_extract", "security_checks_extract")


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
        if completed is None:
            return answer(
                "degraded",
                "backup.failed_none_completed",
                "The last automatic backup failed, and none has finished yet",
            )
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
    restored = or_(
        AuditLog.action == "backup.restored",
        and_(
            AuditLog.action == "backup.restore_failed",
            AuditLog.diff["stage"].astext.in_(RESTORE_STAGES_AFTER_DATABASE),
        ),
    )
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

    def answer(
        status: HealthStatus, code: str, detail: str, **more: str | int | float
    ) -> HealthComponent:
        return _component(
            "audit_export",
            status,
            code,
            detail,
            params={"count": pending, **more},
            value=pending if facts.has_cursor else None,
        )

    # ``last_run_at`` moves when a batch is delivered or nothing waits, not when
    # the task runs, so a collector that refuses every batch ends here too.
    if not facts.has_cursor or facts.last_run_at is None or facts.now - facts.last_run_at > window:
        if just_started:
            return answer(
                "ok", "audit_export.waiting_first_run", "Beat just started; no run was due yet"
            )
        if not facts.has_cursor or facts.last_run_at is None:
            return answer(
                "degraded",
                "audit_export.never_delivered",
                "Nothing has been delivered to this destination yet",
            )
        minutes = _minutes(facts.now - facts.last_run_at)
        return answer(
            "degraded",
            "audit_export.not_delivering",
            f"The export has not delivered for {minutes} min",
            minutes=minutes,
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


async def read_export_facts(
    session: AsyncSession, *, destination: str, beat_started_at: datetime | None
) -> ExportFacts:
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
    return ExportFacts(
        now=now,
        has_cursor=cursor is not None,
        last_run_at=cursor.last_run_at if cursor else None,
        advanced_at=cursor.updated_at if cursor else None,
        pending=pending,
        oldest_pending_at=oldest,
        beat_started_at=beat_started_at,
    )


async def probe_audit_export(
    session: AsyncSession, *, destination: str, beat_started_at: datetime | None
) -> HealthComponent:
    facts = await read_export_facts(
        session, destination=destination, beat_started_at=beat_started_at
    )
    return judge_export(
        facts, window=export_window(), lag=timedelta(seconds=audit_export_lag_seconds())
    )


# ---------------------------------------------------------------------------
# migrations
# ---------------------------------------------------------------------------


async def probe_migrations(session: AsyncSession) -> HealthComponent:
    return judge_migrations(await check_schema_readiness(session))


def judge_migrations(result: ReadinessResult) -> HealthComponent:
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
    if not known_revisions().issuperset(result.current):
        return _component(
            "migrations",
            "down",
            "migrations.ahead",
            f"Schema at revision {current}, which this release does not know "
            f"(it expects {expected}). Run the release the database was upgraded with",
            params=params,
        )
    return _component(
        "migrations",
        "down",
        "migrations.behind",
        f"Schema at revision {current}, this release expects {expected}. "
        "Run alembic upgrade head",
        params=params,
    )


# ---------------------------------------------------------------------------
# queues and the engine queue
# ---------------------------------------------------------------------------


def queue_thresholds() -> dict[str, int]:
    """The queues a worker can be asked about, with the queue alert's threshold."""
    from tasks.celery_app import _DEFAULT_QUEUE, _SCAN_QUEUE, _SECURITY_CHECK_QUEUE

    return {
        _SCAN_QUEUE: queue_backlog_alert_scan_queue_threshold(),
        _DEFAULT_QUEUE: queue_backlog_alert_default_queue_threshold(),
        _SECURITY_CHECK_QUEUE: queue_backlog_alert_security_check_queue_threshold(),
    }


def judge_queues(lengths: Mapping[str, int]) -> HealthComponent:
    """Messages waiting per queue, against the queue alert's thresholds.

    One reading cannot tell a backlog that drains from one that does not, so
    a queue over its threshold reads as backlogged either way.
    """
    thresholds = queue_thresholds()
    scan, default, security_check = (lengths[queue] for queue in thresholds)
    # A threshold of 0 would call an empty queue backlogged.
    over = any(lengths[q] >= max(limit, 1) for q, limit in thresholds.items())
    return _component(
        "queues",
        "degraded" if over else "ok",
        "queues.backlog" if over else "queues.waiting",
        f"Waiting: scan {scan}, default {default}, security checks {security_check}",
        params={"scan": scan, "default": default, "security_check": security_check},
        value=scan + default + security_check,
    )


def engine_in_use() -> bool:
    return "bomlens" in (scan_engine(), scan_container_engine())


@dataclass(frozen=True)
class EngineFacts:
    #: Scans the engine has not started yet.
    queued: int
    #: How long the longest-waiting queued engine scan has waited.
    oldest_seconds: int
    #: Whether an engine scan started within the longest a scan may run.
    started_recently: bool


def _clean_ups_during(limit: int) -> int:
    """How many of the engine's clean-up messages beat sends in ``limit`` seconds."""
    from tasks.celery_app import _ENGINE_TASK_NAMES

    now = datetime.now(UTC)
    periods = [
        period_of(entry["schedule"], now)
        for entry in beat_schedule().values()
        if entry["task"] in _ENGINE_TASK_NAMES
    ]
    return sum(int(timedelta(seconds=limit) / period) for period in periods if period)


def judge_engine(messages: int, facts: EngineFacts) -> HealthComponent:
    """The engine worker answers no control command, so only its queue speaks.

    The queue is worked in order, so a scan can wait for hours behind others
    without a fault. But a slot is held for at most the scan time limit: when
    nothing has started for that long while a scan waits, no slot came free.

    ``messages`` is the queue's length, and holds more than scans: beat puts the
    engine's own clean-up there every five minutes, behind them. They are no
    backlog, but with no scan to wait for they show a worker that has stopped.
    """
    limit = scan_hard_time_limit_seconds()
    minutes = limit // 60
    waiting = min(messages, facts.queued)

    def answer(
        status: HealthStatus, code: str, detail: str, **more: str | int | float
    ) -> HealthComponent:
        return _component(
            "engine", status, code, detail, params={"count": waiting, **more}, value=waiting
        )

    if waiting and facts.oldest_seconds > limit and not facts.started_recently:
        return answer(
            "degraded",
            "engine.not_picked_up",
            f"{count_noun(waiting, 'scan')} waiting, and no engine scan has started for "
            f"{minutes} min, the longest a scan may run. Check the engine worker",
            minutes=minutes,
        )
    clean_ups = _clean_ups_during(limit)
    # Two more than fit: one may have been sent just before, one just after.
    if clean_ups and messages - waiting > clean_ups + 2 and not facts.started_recently:
        return answer(
            "degraded",
            "engine.not_reading",
            f"The engine queue has not been read for more than {minutes} min. "
            "Check the engine worker",
            minutes=minutes,
        )
    detail = f"{count_noun(waiting, 'scan')} waiting for the engine worker"
    if waiting >= max(queue_backlog_alert_scan_queue_threshold(), 1):
        return answer("degraded", "engine.backlog", detail)
    return answer("ok", "engine.waiting", detail)


async def read_engine_facts(session: AsyncSession) -> EngineFacts:
    kinds = [
        kind
        for kind, engine in (("source", scan_engine()), ("container", scan_container_engine()))
        if engine == "bomlens"
    ]
    limit = timedelta(seconds=scan_hard_time_limit_seconds())
    row = (
        await session.execute(
            select(
                select(func.max(func.extract("epoch", func.now() - Scan.created_at)))
                .where(Scan.status == "queued", Scan.kind.in_(kinds))
                .scalar_subquery(),
                select(func.count())
                .select_from(Scan)
                .where(Scan.status == "queued", Scan.kind.in_(kinds))
                .scalar_subquery(),
                select(Scan.id)
                .where(Scan.started_at > func.now() - limit, Scan.kind.in_(kinds))
                .exists(),
            )
        )
    ).one()
    return EngineFacts(
        oldest_seconds=int(row[0] or 0), queued=int(row[1]), started_recently=bool(row[2])
    )


__all__ = [
    "PENDING_COUNT_CAP",
    "BackupFacts",
    "ComponentName",
    "EngineFacts",
    "ExportFacts",
    "backup_due",
    "engine_in_use",
    "export_window",
    "judge_backup",
    "judge_beat",
    "judge_engine",
    "judge_export",
    "judge_migrations",
    "judge_queues",
    "judge_workers",
    "probe_audit_export",
    "probe_backup",
    "probe_migrations",
    "queue_thresholds",
    "read_backup_facts",
    "read_engine_facts",
    "read_export_facts",
    "read_ran_recently",
    "unreadable",
    "workers_should_have_run",
]
