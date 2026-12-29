# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Make the diagnostics file: the installation's state, fit to hand on.

What may be in it is decided by ``schemas.diagnostics``. This module reads,
through the same functions as the health page, the task screen and
``/metrics``, and sorts the answers into those models. Two rules hold for all
of it:

* A part that cannot be read says so and costs nothing else. Reads run side by
  side as far as they can, each has a limit, and at :data:`COLLECT_SECONDS`
  the file is put together from what there is.
* Nothing an exception, a setting or a row says as free text is passed on,
  into the file or into a log.

``python -m scripts.diagnostics`` prints the same file on the server. With
PostgreSQL down that is the only way to it, because the API has to read the
signed-in user first.
"""

from __future__ import annotations

import asyncio
import errno
import platform
import re
import socket
import uuid
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Final, TypeVar

import redis as _redis
import structlog
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import get_audit_context
from core.config import (
    audit_export_lag_seconds,
    audit_export_url,
    gate_verdicts_enabled,
    slsa_builder_version,
    trustedoss_commit,
)
from core.readiness import ReadinessResult, check_schema_readiness, compute_expected_heads
from models import AuditLog, Scan
from models.scan import SCAN_KIND_VALUES
from models.sync_state import SKIPPED_REASON_VALUES
from schemas import diagnostics as out
from schemas.admin_ops import AdminDiskItem, HealthComponent
from schemas.admin_tasks import TaskRunOut
from services import admin_disk_service as disk
from services import admin_health_checks as checks
from services import admin_health_service as health
from services import admin_task_service as tasks
from services import diagnostics_settings as settings
from services import metrics_service as metrics
from services.beat_schedule import beat_schedule
from services.beat_state import BeatState, read_beat_state
from services.bounded_reads import (
    DatabaseReads,
    NoFreeConnection,
    blocking_read,
    bounded_write,
)
from services.trivy_health_service import get_trivy_db_status_cached

log = structlog.get_logger("services.diagnostics")

T = TypeVar("T")
Model = TypeVar("Model", bound=out.Closed)

FORMAT_VERSION: Final = 1

#: One database read, and all of them. ``DatabaseReads`` may take a second
#: more to give up and another to close.
DATABASE_READ_SECONDS: Final = 4.0
DATABASE_TOTAL_SECONDS: Final = 12.0
#: Longer than the sockets' own limits together.
BLOCKING_READ_SECONDS: Final = 5.0
#: When the file is put together, whatever has not answered by then.
COLLECT_SECONDS: Final = 15.0
#: The audit row, and a second each to give up and to close.
AUDIT_SECONDS: Final = 3.0
#: An answer, whatever is broken. ``bounded_reads`` adds up to two seconds to
#: :data:`AUDIT_SECONDS`.
TOTAL_SECONDS: Final = COLLECT_SECONDS + AUDIT_SECONDS + 2.0

_DAY_HOURS: Final = 24
_WEEK_HOURS: Final = 7 * _DAY_HOURS
#: ``query_canceled`` and ``lock_not_available``.
_TIME_LIMIT_STATES: Final = frozenset({"57014", "55P03"})
_REDIS_VERSION: Final = re.compile(r"([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})")
_SCALE_TABLES: Final[Mapping[str, str]] = {
    "users": "users",
    "teams": "groups",
    "projects": "projects",
    "scans": "scans",
    "vulnerabilities": "vulnerabilities",
}


class DiagnosticsBusy(Exception):
    """This process is already making one."""


class NotReleasable(Exception):
    """The finished file holds something its models do not allow."""


class NotRecorded(Exception):
    """The audit row could not be written, so the file must not leave."""


# ---------------------------------------------------------------------------
# Why something could not be read
# ---------------------------------------------------------------------------


def _chain(exc: BaseException) -> Iterator[BaseException]:
    """``exc`` and what it wraps. Drivers bury the reason a few levels down."""
    waiting: list[BaseException | None] = [exc]
    seen: set[int] = set()
    while waiting:
        current = waiting.pop(0)
        if not isinstance(current, BaseException) or id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        waiting += [
            getattr(current, "orig", None),
            current.__cause__,
            current.__context__,
            *getattr(current, "exceptions", ()),
        ]


def failure_of(exc: BaseException) -> str:
    for one in _chain(exc):
        if isinstance(one, NoFreeConnection):
            return "busy"
        if isinstance(one, TimeoutError | _redis.exceptions.TimeoutError):
            return "timeout"
        if getattr(one, "sqlstate", None) in _TIME_LIMIT_STATES:
            return "timeout"
    return "error"


def refusal_of(exc: BaseException) -> str:
    """:func:`failure_of`, and how PostgreSQL or Redis turned the portal away.

    ``unresolved`` is the host name: in Compose a container that is not running
    has none.
    """
    for one in _chain(exc):
        if isinstance(one, _redis.exceptions.AuthenticationError) or str(
            getattr(one, "sqlstate", None) or ""
        ).startswith("28"):
            return "auth_failed"
    for one in _chain(exc):
        if isinstance(one, socket.gaierror):
            return "unresolved"
        # asyncio joins the refusals of several addresses into one OSError
        # without a number of its own.
        if isinstance(one, OSError) and (
            one.errno == errno.ECONNREFUSED
            or (one.errno is None and f"[Errno {errno.ECONNREFUSED}]" in str(one))
        ):
            return "refused"
    return failure_of(exc)


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------


@dataclass
class _Answers:
    """What has been read so far, by name: a value, or the exception."""

    found: dict[str, Any] = field(default_factory=dict)

    async def keep(self, name: str, reading: Awaitable[Any]) -> None:
        try:
            self.found[name] = await reading
        except Exception as exc:  # noqa: BLE001 - one part, not the file
            log.warning("diagnostics.read_failed", part=name, error_type=type(exc).__name__)
            self.found[name] = exc

    def get(self, name: str) -> Any:
        """Raises what the read raised, or ``TimeoutError`` if it never ended."""
        if name not in self.found:
            raise TimeoutError(name)
        value = self.found[name]
        if isinstance(value, Exception):
            raise value
        return value

    def value(self, name: str) -> Any:
        """The value, or ``None`` when it could not be read."""
        try:
            return self.get(name)
        except Exception:  # noqa: BLE001 - whoever needs the reason uses ``get``
            return None


def _blocking(name: str, read: Callable[[], T]) -> Awaitable[T]:
    return blocking_read(f"diagnostics.{name}", read, seconds=BLOCKING_READ_SECONDS)


def _verdicts_in_use() -> bool:
    """Asks the beat schedule, which a setting the worker refuses can break."""
    try:
        return gate_verdicts_enabled()
    except Exception as exc:  # noqa: BLE001 - one component, not the file
        log.warning("diagnostics.schedule_unreadable", error_type=type(exc).__name__)
        return False


def _redis_version() -> str:
    client = health.redis_client()
    try:
        return str(client.info("server")["redis_version"])
    finally:
        client.close()


async def _read_outside_the_database(answers: _Answers) -> None:
    async def redis_parts() -> None:
        await answers.keep("redis", _blocking("redis", health.ping_redis))
        reads: dict[str, Callable[[], Any]] = {
            "workers": health.ask_workers,
            "beat": read_beat_state,
            "queues": health._read_queues,
            "redis_version": _redis_version,
            "worker_build": health._probe_worker_build,
        }
        if _verdicts_in_use():
            reads["gate_verdict_repost"] = health.read_repost_run
        refused = answers.found["redis"]
        if isinstance(refused, Exception):
            # They would only wait for the same silence.
            answers.found.update(dict.fromkeys(reads, refused))
            return
        await asyncio.gather(
            *(answers.keep(name, _blocking(name, read)) for name, read in reads.items())
        )

    await asyncio.gather(
        redis_parts(),
        answers.keep("volumes", disk.read_volumes()),
        answers.keep(
            "vulnerability_database",
            _blocking("vulnerability_database", get_trivy_db_status_cached),
        ),
        answers.keep("code_migration", _blocking("code_migration", compute_expected_heads)),
    )


async def _database_version(session: AsyncSession) -> int:
    return int(await session.scalar(text("SELECT current_setting('server_version_num')")))


async def _migrations(session: AsyncSession) -> ReadinessResult:
    result = await check_schema_readiness(session)
    if result.exception is not None:
        raise result.exception
    return result


async def _scale(session: AsyncSession) -> dict[str, float]:
    """PostgreSQL's own estimates: a count would read the largest tables."""
    rows = await session.execute(
        text(
            "SELECT c.relname, c.reltuples FROM pg_class c "
            "JOIN unnest(CAST(:names AS text[])) AS n(name) ON c.oid = to_regclass(n.name)"
        ),
        {"names": list(_SCALE_TABLES.values())},
    )
    return {str(name): float(estimate) for name, estimate in rows}


async def _current_scans(session: AsyncSession) -> tuple[Any, ...]:
    queued, running = Scan.status == "queued", Scan.status == "running"
    started = func.coalesce(Scan.started_at, Scan.created_at)
    row = await session.execute(
        select(
            func.count().filter(queued),
            func.count().filter(running),
            func.max(func.extract("epoch", func.now() - Scan.created_at)).filter(queued),
            func.max(func.extract("epoch", func.now() - started)).filter(running),
        ).where(Scan.status.in_(("queued", "running")))
    )
    return tuple(row.one())


async def _finished_scans(session: AsyncSession) -> dict[tuple[str, str], tuple[int, int]]:
    """By kind and outcome, for a day and for a week, in one pass.

    A scan that could not be put on the queue has ``failed`` without a
    ``completed_at``, and counts by the time it was asked for.

    No index leads with ``completed_at``, so this may read the whole table. It
    is asked once, by a person, and ends at its time limit.
    """
    rows = await session.execute(
        text(
            "SELECT kind::text, status::text,"
            " count(*) FILTER (WHERE ended >= now() - make_interval(hours => :day)),"
            " count(*)"
            " FROM (SELECT kind, status, CASE WHEN status = 'failed'"
            "  THEN coalesce(completed_at, created_at) ELSE completed_at END AS ended"
            "  FROM scans) AS finished"
            " WHERE ended >= now() - make_interval(hours => :week)"
            " GROUP BY 1, 2"
        ),
        {"day": _DAY_HOURS, "week": _WEEK_HOURS},
    )
    return {(kind, status): (int(day), int(week)) for kind, status, day, week in rows}


async def _read_the_database(answers: _Answers) -> None:
    now = datetime.now(UTC)
    destination = audit_export_url()

    async def ran_recently(session: AsyncSession) -> bool:
        window = int(tasks.beat_stale_after(now).total_seconds())
        return await checks.read_ran_recently(session, window)

    async def schedule_rows(session: AsyncSession) -> tasks.ScheduleRows:
        return await tasks.read_schedule_rows(session, list(beat_schedule()), now)

    async def export_facts(session: AsyncSession) -> checks.ExportFacts:
        return await checks.read_export_facts(
            session, destination=destination or "", beat_started_at=None
        )

    # The table that can be large comes last: a slow read of it must not use
    # up the time of the others.
    reads: list[tuple[str, Callable[[AsyncSession], Awaitable[Any]]]] = [
        ("postgres", health._select_one),
        ("database_version", _database_version),
        ("migrations", _migrations),
        ("schedule_rows", schedule_rows),
        ("ran_recently", ran_recently),
        ("backup", checks.probe_backup),
        *([("audit_export", export_facts)] if destination is not None else []),
        ("database_size", disk.read_database_size),
        ("scale", _scale),
        ("current_scans", _current_scans),
        ("active_scans", health._probe_active_scans),
        *([("engine", checks.read_engine_facts)] if checks.engine_in_use() else []),
        ("finished_scans", _finished_scans),
        ("stages_degraded", lambda s: metrics._scan_stages_degraded(s, _WEEK_HOURS)),
        ("scancode_skipped", lambda s: metrics._scancode_skipped(s, _WEEK_HOURS)),
        ("lookups_skipped", lambda s: metrics._license_lookups_skipped(s, _WEEK_HOURS)),
        # The slowest on a large table, so that running out of time costs no other.
        ("vulnerability_rematch", health._probe_vulnerability_rematch),
    ]
    async with DatabaseReads(
        each=DATABASE_READ_SECONDS, total=DATABASE_TOTAL_SECONDS
    ) as database:
        no_connection: NoFreeConnection | None = None
        for name, read in reads:
            if no_connection is not None:
                # The wait for one used up the time of them all. "busy" is why.
                answers.found[name] = no_connection
                continue
            await answers.keep(name, database.read(read))
            if isinstance(answers.found[name], NoFreeConnection):
                no_connection = answers.found[name]


# ---------------------------------------------------------------------------
# Sorting the answers into the file
# ---------------------------------------------------------------------------


def _part(build: Callable[[], T]) -> out.Read[Any]:
    try:
        return out.Read(data=build())
    except Exception as exc:  # noqa: BLE001 - one part, not the file
        # A value the models refuse ends here too, and its text stays here.
        return out.Read(failure=failure_of(exc))


def _listed(value: object, listed: Sequence[str]) -> str:
    return value if isinstance(value, str) and value in listed else out.OTHER


def _shaped(value: str, pattern: str) -> str:
    return value if re.fullmatch(pattern, value) and "\n" not in value else out.OTHER


def _bounded(value: float, high: int = out.COUNT_MAX) -> int:
    return int(min(max(value, 0), high))


def _versions(answers: _Answers) -> out.DiagnosticsVersions:
    def postgresql() -> out.DiagnosticsVersionNumbers:
        number = answers.get("database_version")
        return out.DiagnosticsVersionNumbers(major=number // 10_000, minor=number % 10_000)

    def redis() -> out.DiagnosticsVersionNumbers:
        match = _REDIS_VERSION.fullmatch(answers.get("redis_version"))
        if match is None:
            raise ValueError("not a version")
        major, minor, patch = (int(part) for part in match.groups())
        return out.DiagnosticsVersionNumbers(major=major, minor=minor, patch=patch)

    def revisions(found: Sequence[str]) -> list[str]:
        return [_shaped(revision, out.REVISION_PATTERN) for revision in found[:10]]

    major, minor, patch = (int(part) for part in platform.python_version_tuple()[:3])
    return out.DiagnosticsVersions(
        product=_shaped(slsa_builder_version(), out.RELEASE_PATTERN),
        commit=_shaped(trustedoss_commit(), out.COMMIT_PATTERN),
        python=out.DiagnosticsVersionNumbers(major=major, minor=minor, patch=patch),
        postgresql=_part(postgresql),
        redis=_part(redis),
        code_migration=_part(lambda: revisions(answers.get("code_migration"))),
        database_migration=_part(lambda: revisions(answers.get("migrations").current)),
    )


def _health(answers: _Answers, now: datetime) -> list[out.DiagnosticsComponent]:
    def beat() -> Any:
        return tasks.beat_status_of(answers.get("beat"), now)

    def workers() -> HealthComponent:
        replies = answers.get("workers")
        lengths = answers.value("queues")
        state = None if answers.value("beat") is None else beat()
        needed = list(checks.queue_thresholds())
        idle = None
        if (
            not replies
            and state is not None
            and checks.workers_should_have_run(state, now)
            and answers.value("ran_recently") is False
        ):
            idle = state.stale_after_seconds // 60
        waiting = None if lengths is None else sum(lengths[queue] for queue in needed)
        return checks.judge_workers(replies, needed=needed, waiting=waiting, idle_minutes=idle)

    def postgres() -> HealthComponent:
        answers.get("postgres")
        return HealthComponent(name="postgres", status="ok", detail=None, value=None)

    def last_24h_errors() -> HealthComponent:
        counts = answers.get("finished_scans").items()
        return health.judge_last_24h_errors(
            sum(day for (_, status), (day, _) in counts if status == "failed")
        )

    def audit_export() -> HealthComponent:
        status = None if answers.value("beat") is None else beat()
        facts = replace(
            answers.get("audit_export"),
            beat_started_at=None if status is None else status.started_at,
        )
        return checks.judge_export(
            facts,
            window=checks.export_window(),
            lag=timedelta(seconds=audit_export_lag_seconds()),
        )

    def engine() -> HealthComponent:
        from tasks.celery_app import _ENGINE_QUEUE

        return checks.judge_engine(answers.get("queues")[_ENGINE_QUEUE], answers.get("engine"))

    rows: dict[checks.ComponentName, Callable[[], HealthComponent]] = {
        "postgres": postgres,
        "redis": lambda: answers.get("redis"),
        "celery": workers,
        "beat": lambda: checks.judge_beat(beat(), now),
        "disk": lambda: health._probe_disk(answers.get("volumes")),
        "active_scans": lambda: answers.get("active_scans"),
        "last_24h_errors": last_24h_errors,
        "vulnerability_rematch": lambda: answers.get("vulnerability_rematch"),
        "backup": lambda: answers.get("backup"),
        "migrations": lambda: checks.judge_migrations(answers.get("migrations")),
        "queues": lambda: checks.judge_queues(answers.get("queues")),
    }
    if checks.engine_in_use():
        rows["engine"] = engine
    if audit_export_url() is not None:
        rows["audit_export"] = audit_export
    if _verdicts_in_use():
        rows["gate_verdict_repost"] = lambda: health.judge_repost(
            answers.get("gate_verdict_repost")
        )
    rows["worker_build"] = lambda: answers.get("worker_build")
    return [_component(name, judge) for name, judge in rows.items()]


def _component(
    name: checks.ComponentName, judge: Callable[[], HealthComponent]
) -> out.DiagnosticsComponent:
    try:
        row = judge()
        return out.DiagnosticsComponent(
            name=name,
            status=row.status,
            detail_code=(
                None
                if row.detail_code is None
                else _listed(row.detail_code, out.HEALTH_DETAIL_CODES)
            ),
            value=row.value,
            failure=None,
        )
    except Exception as exc:  # noqa: BLE001 - one component, not the file
        store = name in ("postgres", "redis")
        failure = refusal_of(exc) if store else failure_of(exc)
        row = checks.unreadable(name, exc)
        return out.DiagnosticsComponent(
            name=name,
            # As on the page: a store that does not answer is down, unless it
            # was this process that had no connection left to ask with.
            status="down" if store and failure != "busy" else row.status,
            detail_code=row.detail_code,
            value=None,
            failure=failure,
        )


def _vulnerability_database(answers: _Answers) -> out.DiagnosticsVulnerabilityDatabase:
    status = answers.get("vulnerability_database")
    if status.metadata_unusable:
        raise ValueError("not what a finished download leaves")
    hours = status.refresh_interval_hours
    return out.DiagnosticsVulnerabilityDatabase(
        updated_at=status.last_update,
        freshness=status.freshness,
        # Out of range is for the setting's own line to say.
        refresh_interval_hours=(
            hours if hours <= settings.NUMBERS["TRIVY_DB_REFRESH_HOURS"].high else None
        ),
    )


def _skipped_reason(reason: str | None) -> str | None:
    if reason is None or reason in SKIPPED_REASON_VALUES:
        return reason
    # What follows the prefix is whatever the task raised.
    return out.UNEXPECTED if reason.startswith(f"{out.UNEXPECTED}:") else out.OTHER


def _last_run(run: TaskRunOut | None) -> out.DiagnosticsLastRun | None:
    if run is None:
        return None
    duration = run.duration_seconds
    return out.DiagnosticsLastRun(
        started_at=run.started_at,
        finished_at=run.finished_at,
        outcome=run.outcome,
        duration_seconds=None if duration is None else min(duration, float(out.COUNT_MAX)),
        skipped_reason=_skipped_reason(run.skipped_reason),
        detail_code=(
            None
            if run.detail_code is None
            else _listed(run.detail_code, out.TASK_DETAIL_CODES)
        ),
    )


def _scheduled_tasks(answers: _Answers, now: datetime) -> out.DiagnosticsScheduledTasks:
    def beat() -> out.DiagnosticsBeat:
        state: BeatState = answers.get("beat")
        status = tasks.beat_status_of(state, now)
        return out.DiagnosticsBeat(
            state=status.state,
            last_published_at=status.last_published_at,
            started_at=status.started_at,
            unlisted=len(tasks.unlisted_names(state)),
        )

    def entries() -> list[out.DiagnosticsScheduledTask]:
        state: BeatState | None = answers.value("beat")
        judged = tasks.judge_schedules(
            list(beat_schedule()), answers.get("schedule_rows"), state, now
        )
        if judged.late and state is not None:
            replies = answers.value("workers")
            lengths = answers.value("queues") or {}
            tasks.set_late_causes(
                judged,
                state,
                replied=None if replies is None else bool(replies),
                consumed=_consumed(replies or {}),
                lengths={entry.queue: lengths.get(entry.queue) for entry in judged.late},
            )
        return [
            out.DiagnosticsScheduledTask(
                name=item.name,
                state=item.state,
                late_cause=item.late_cause,
                last_run=_last_run(item.last_run),
            )
            for item in judged.items
        ]

    return out.DiagnosticsScheduledTasks(beat=_part(beat), tasks=_part(entries))


def _consumed(replies: Mapping[str, list[dict[str, Any]]]) -> set[str]:
    return {str(queue["name"]) for queues in replies.values() for queue in queues}


def _workers(answers: _Answers) -> out.DiagnosticsWorkers:
    replies = answers.get("workers")
    consumed = _consumed(replies)
    return out.DiagnosticsWorkers(
        answered=len(replies),
        queues_without_worker=[
            queue for queue in checks.queue_thresholds() if queue not in consumed
        ],
    )


def _volumes(answers: _Answers) -> list[out.DiagnosticsVolume]:
    def failed(name: str, exc: BaseException) -> out.DiagnosticsVolume:
        return out.DiagnosticsVolume(
            name=name,
            failure=failure_of(exc),
            status=None,
            total_bytes=None,
            used_bytes=None,
            used_pct=None,
        )

    def volume(name: str) -> out.DiagnosticsVolume:
        if name == "postgres":
            # No limit of its own to compare with: the volume it is on is.
            return out.DiagnosticsVolume(
                name=name,
                failure=None,
                status="ok",
                total_bytes=None,
                used_bytes=_bounded(answers.get("database_size"), out.BYTES_MAX),
                used_pct=None,
            )
        found: list[AdminDiskItem] = answers.get("volumes")
        item = next(item for item in found if item.name == name)
        if item.error is not None:
            if name == "redis":
                answers.get("redis")
            raise TimeoutError if item.error == disk.TIMED_OUT else OSError
        return out.DiagnosticsVolume(
            name=name,
            failure=None,
            status=item.status,
            total_bytes=(
                None
                if item.total_bytes is None
                else _bounded(item.total_bytes, out.BYTES_MAX)
            ),
            used_bytes=(
                None if item.used_bytes is None else _bounded(item.used_bytes, out.BYTES_MAX)
            ),
            used_pct=None if item.used_pct is None else min(max(item.used_pct, 0.0), 100.0),
        )

    volumes = []
    for name in out.VOLUME_NAMES:
        try:
            volumes.append(volume(name))
        except Exception as exc:  # noqa: BLE001 - one volume, not the file
            volumes.append(failed(name, exc))
    return volumes


def _scans_now(answers: _Answers) -> out.DiagnosticsCurrentScans:
    queued, running, waited, ran = answers.get("current_scans")
    return out.DiagnosticsCurrentScans(
        queued=int(queued),
        running=int(running),
        longest_queued_seconds=None if waited is None else _bounded(waited),
        longest_running_seconds=None if ran is None else _bounded(ran),
    )


def _finished(answers: _Answers) -> list[out.DiagnosticsFinishedScans]:
    counts = answers.get("finished_scans")
    return [
        out.DiagnosticsFinishedScans(kind=kind, status=status, last_24_hours=day, last_7_days=week)
        for kind in SCAN_KIND_VALUES
        for status in out.FINISHED_STATUSES
        for day, week in [counts.get((kind, status), (0, 0))]
    ]


def _scan_stages(answers: _Answers) -> out.DiagnosticsScanStages:
    return out.DiagnosticsScanStages(
        degraded=_part(
            lambda: [
                out.DiagnosticsDegradedStage(stage=stage, reason=reason, scans=count)
                for (stage, reason), count in sorted(answers.get("stages_degraded").items())
            ]
        ),
        scancode_skipped=_part(
            lambda: [
                out.DiagnosticsScancodeSkipped(reason=reason, scans=count)
                for reason, count in answers.get("scancode_skipped").items()
            ]
        ),
        license_lookups_skipped=_part(
            lambda: [
                # A sum of numbers from scan metadata, so bounded here.
                out.DiagnosticsLicenseLookupsSkipped(reason=reason, lookups=_bounded(count))
                for reason, count in answers.get("lookups_skipped").items()
            ]
        ),
    )


def _settings() -> out.DiagnosticsSettings:
    choices = []
    for name in settings.CHOICES:
        state, choice = settings.read_choice(name)
        choices.append(out.DiagnosticsChoiceSetting(name=name, state=_state(state), value=choice))
    numbers = []
    for name in settings.NUMBERS:
        state, number = settings.read_number(name)
        numbers.append(out.DiagnosticsNumberSetting(name=name, state=_state(state), value=number))
    switches = []
    for name in settings.SWITCHES:
        state, on = settings.read_switch(name)
        switches.append(out.DiagnosticsSwitchSetting(name=name, state=_state(state), value=on))
    rates = []
    for name in settings.RATES:
        state, requests, per = settings.read_rate(name)
        rates.append(
            out.DiagnosticsRateSetting(name=name, state=_state(state), requests=requests, per=per)
        )
    return out.DiagnosticsSettings(
        choices=choices,
        numbers=numbers,
        switches=switches,
        rate_limits=rates,
        addresses_names_and_secrets=[
            out.DiagnosticsPresenceSetting(name=name, configured=settings.is_configured(name))
            for name in settings.PRESENCE
        ],
    )


def _state(state: str) -> Any:
    return state


def bucket(estimate: float | None) -> str:
    """The order of magnitude of a row count. -1 is a table never analysed."""
    if estimate is None or estimate < 0:
        return out.UNKNOWN
    rows = int(estimate)
    if rows == 0:
        return "0"
    digits = len(str(rows))
    return out.SCALE_BUCKETS[digits] if digits <= 7 else "10000000+"


def _scale_of(answers: _Answers) -> out.DiagnosticsScale:
    estimates = answers.get("scale")
    return out.DiagnosticsScale(
        **{name: bucket(estimates.get(table)) for name, table in _SCALE_TABLES.items()}
    )


def _incomplete(sections: Mapping[str, Any]) -> list[str]:
    """The sections with a ``failure`` anywhere in them."""

    def failed(value: Any) -> bool:
        if isinstance(value, out.Closed):
            return getattr(value, "failure", None) is not None or any(
                failed(getattr(value, name)) for name in type(value).model_fields
            )
        return isinstance(value, list) and any(failed(one) for one in value)

    return [name for name in out.SECTIONS if failed(sections[name])]


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------


async def collect() -> out.Diagnostics:
    """Read everything there is, within :data:`COLLECT_SECONDS`."""
    answers = _Answers()
    readers = {
        asyncio.create_task(_read_outside_the_database(answers)),
        asyncio.create_task(_read_the_database(answers)),
    }
    try:
        done, _ = await asyncio.wait(readers, timeout=COLLECT_SECONDS)
    finally:
        for reader in readers:
            reader.cancel()
    for reader in done:
        # A reader itself, not one of its reads: its parts read as unanswered.
        if not reader.cancelled() and (broken := reader.exception()) is not None:
            log.error("diagnostics.reader_failed", error_type=type(broken).__name__)

    now = datetime.now(UTC)
    sections: dict[str, Any] = {
        "versions": _versions(answers),
        "health": _health(answers, now),
        "vulnerability_database": _part(lambda: _vulnerability_database(answers)),
        "scheduled_tasks": _scheduled_tasks(answers, now),
        "queues": _part(
            lambda: [
                out.DiagnosticsQueue(name=name, length=length)
                for name, length in answers.get("queues").items()
            ]
        ),
        "workers": _part(lambda: _workers(answers)),
        "disk": _volumes(answers),
        "scans": _part(lambda: _scans_now(answers)),
        "finished_scans": _part(lambda: _finished(answers)),
        "scan_stages": _scan_stages(answers),
        "settings": _part(_settings),
        "scale": _part(lambda: _scale_of(answers)),
    }
    return out.Diagnostics(
        format_version=FORMAT_VERSION,
        created_at=now,
        incomplete_sections=_incomplete(sections),
        **sections,
    )


def serialize(diagnostics: out.Diagnostics) -> bytes:
    """The file's bytes, read back through the models before anyone gets them.

    The models are checked when they are built, but one can be built without
    (``model_construct``), and a field can be added that serializes more than
    it was given. What leaves is what counts.
    """
    payload = diagnostics.model_dump_json(indent=2).encode()
    try:
        out.Diagnostics.model_validate_json(payload)
    except ValueError as exc:
        # Pydantic's message quotes the value it refused.
        log.error("diagnostics.not_releasable", error_type=type(exc).__name__)
        raise NotReleasable from None
    return payload


def filename(created_at: datetime) -> str:
    return f"bomlens-portal-diagnostics-{created_at.astimezone(UTC):%Y%m%dT%H%M%SZ}.json"


async def record_export(diagnostics: out.Diagnostics, actor_id: uuid.UUID) -> None:
    """Put on record that the file was made and sent out.

    Before the answer, so no file leaves without a row. That it arrived is not
    known, and a row may exist for one that did not leave: when the commit ran
    out of time, or the connection broke after it.
    """
    context = get_audit_context()
    incomplete = list(diagnostics.incomplete_sections)

    async def write(session: AsyncSession) -> None:
        session.add(
            AuditLog(
                actor_user_id=actor_id,
                team_id=None,
                target_table="diagnostics",
                target_id=None,
                action="diagnostics.exported",
                request_id=context.get("request_id"),
                ip=context.get("ip"),
                user_agent=context.get("user_agent"),
                diff={"sections": list(out.SECTIONS), "incomplete": incomplete},
            )
        )

    try:
        await bounded_write(write, seconds=AUDIT_SECONDS)
    except Exception as exc:
        log.error("diagnostics.not_recorded", error_type=type(exc).__name__)
        raise NotRecorded from None


_making = False


@contextmanager
def one_at_a_time() -> Iterator[None]:
    """At most one file in the making per process, so that asking again and
    again costs a struggling installation one set of reads."""
    global _making
    if _making:
        raise DiagnosticsBusy
    _making = True
    try:
        yield
    finally:
        _making = False


async def export(actor_id: uuid.UUID) -> tuple[bytes, str]:
    """``(file, file name)``, once the audit row is committed."""
    with one_at_a_time():
        diagnostics = await collect()
        payload = serialize(diagnostics)
        await record_export(diagnostics, actor_id)
    return payload, filename(diagnostics.created_at)


__all__ = [
    "TOTAL_SECONDS",
    "DiagnosticsBusy",
    "NotRecorded",
    "NotReleasable",
    "bucket",
    "collect",
    "export",
    "failure_of",
    "filename",
    "record_export",
    "refusal_of",
    "serialize",
]
