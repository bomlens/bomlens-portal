# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Admin system-health service — Phase 4 PR #14.

Aggregates the per-component probes the ops dashboard polls every 30s:

  - postgres        — ``SELECT 1``.
  - redis           — ``PING``.
  - celery          - which queues some worker consumes (``active_queues``).
  - disk            - :func:`services.admin_disk_service.read_volumes`.
  - active_scans    — count of ``status IN ('queued', 'running')``.
  - last_24h_errors - count of ``status='failed'`` that ended in the last 24h.
  - worker_build    - what the scan workers last saw of ``worker-build``.

W6-#43a (ADR-0001): the DT breaker probe was removed when DT was replaced
by Trivy; the Trivy DB health panel is a separate W6-#43e follow-up.

  - beat, backup, audit_export, migrations, queues, engine: see
    ``services.admin_health_checks``.

Each probe is independent: a failed probe contributes a single ``down`` /
``degraded`` component without raising, so a partial outage produces a
useful response instead of a 500. Every read has a time limit and leaves
nothing behind (``services.bounded_reads``), and callers that ask at the same
time share one run.

That covers what this module reads. The request itself first looks up the
signed-in user through the request pool, which has no such limit: with
PostgreSQL silent, the page can still hang there, before any probe runs.

CLAUDE.md core rule #11: every accessor reads env at call time. We do not
cache the redis URL / celery app reference at module level.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

import redis as _redis
import structlog
from celery import Celery
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import audit_export_url, gate_verdicts_enabled, redis_url, scan_engine
from core.plural import count_noun, noun
from core.sqlstate import sqlstate_of
from models import Scan
from schemas.admin_ops import (
    AdminDiskItem,
    HealthComponent,
    HealthStatus,
    SystemHealthOut,
)
from schemas.admin_tasks import BeatStatusOut
from services import admin_health_checks as checks
from services import rematch_queue
from services.admin_disk_service import _strip_credentials, read_volumes
from services.admin_task_service import current_beat_status
from services.bounded_reads import DatabaseReads, NoFreeConnection, blocking_read
from services.metrics_service import read_queue_lengths

log = structlog.get_logger("admin.health.service")

T = TypeVar("T")

# ---------------------------------------------------------------------------
# Detail codes
# ---------------------------------------------------------------------------
#
# Every state this service *knows how to describe* carries a stable code, so a
# UI can render it in the reader's language. The English ``detail`` string is
# still populated alongside it: it is what the API, the CLI and any non-UI
# consumer read, and it is the fallback for a code a client does not know.
#
# G0-5 found "no workers responded" sitting in the middle of an otherwise
# Korean admin page. The states below are the ones the product writes itself,
# so they are the ones it can be asked to translate.
#
# Probe EXCEPTIONS deliberately get no code. ``TypeError: connection refused``
# is a diagnostic, and translating it would make it a worse one — the operator
# needs the text the runtime produced, verbatim.


def _now() -> datetime:
    return datetime.now(tz=UTC)


# ---------------------------------------------------------------------------
# Per-component probes
# ---------------------------------------------------------------------------


async def _select_one(session: AsyncSession) -> None:
    await session.execute(text("SELECT 1"))


async def _probe_postgres(database: DatabaseReads) -> HealthComponent:
    try:
        await database.read(_select_one)
    except NoFreeConnection as exc:
        # This process's own limit, which says nothing about the server.
        return checks.unreadable("postgres", exc)
    except Exception as exc:  # noqa: BLE001
        log.warning(
            "admin.health.postgres_failed",
            error_type=type(exc).__name__,
            sqlstate=sqlstate_of(exc),
        )
        return HealthComponent(
            name="postgres",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )
    return HealthComponent(name="postgres", status="ok", detail=None, value=None)


_REDIS_TIMEOUT_SECONDS = 1.0


def redis_client() -> Any:
    """A client for one question, with limits on its sockets."""
    return _redis.Redis.from_url(
        redis_url(),
        decode_responses=True,
        socket_timeout=_REDIS_TIMEOUT_SECONDS,
        socket_connect_timeout=_REDIS_TIMEOUT_SECONDS,
    )


def ping_redis() -> HealthComponent:
    """The ``redis`` row of a server that answered. Raises when none did."""
    client = redis_client()
    try:
        ok = bool(client.ping())
    finally:
        client.close()
    return HealthComponent(
        name="redis",
        status="ok" if ok else "down",
        detail=None if ok else "PING returned False",
        detail_code=None if ok else "redis.ping_false",
        value=None,
    )


def _probe_redis() -> HealthComponent:
    try:
        return ping_redis()
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.health.redis_failed", error_type=type(exc).__name__)
        return HealthComponent(
            name="redis",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )


def _asking_app() -> Any:
    """A Celery app only for asking the workers, with limits on its sockets.

    The portal's own app has none, and must not: a worker waits on its broker
    connection for hours. On a Redis that accepts and says nothing its
    ``inspect`` would never return, whatever its ``timeout``, which only
    counts from the moment the question is sent.
    """
    app = Celery("health", broker=redis_url(), set_as_current=False)
    app.conf.broker_transport_options = {
        "socket_timeout": _REDIS_TIMEOUT_SECONDS,
        "socket_connect_timeout": _REDIS_TIMEOUT_SECONDS,
        "max_retries": 0,
    }
    return app


def ask_workers() -> dict[str, list[dict[str, Any]]]:
    """The queues of every worker that answers within two seconds.

    The engine's worker has remote control off and never answers, so the
    ``engine`` component speaks for it.
    """
    app = _asking_app()
    # One connection, closed here. Celery would send the question over a pooled
    # one, and that pool outlives this app.
    app.control.mailbox.producer_pool = None
    with app.connection_for_write() as connection:
        replies = app.control.inspect(timeout=2.0, connection=connection).active_queues()
    return dict(replies or {})


def _probe_disk(volumes: list[AdminDiskItem]) -> HealthComponent:
    """A one-line summary of the volumes and of Redis's own memory limit.

    The database's size is left out: it has no limit to compare with. A Redis
    that could not be read is the ``redis`` row's to say.
    """
    # Worst-case status across all items wins. ``down`` > ``degraded`` > ``ok``.
    rank = {"ok": 0, "degraded": 1, "down": 2}
    worst: HealthStatus = "ok"
    worst_name = ""
    worst_pct: float | None = None
    for item in volumes:
        if item.name == "redis" and item.error is not None:
            continue
        if rank[item.status] > rank[worst]:
            worst = item.status
            worst_name = item.name
            worst_pct = item.used_pct

    detail: str | None = None
    detail_code: str | None = None
    detail_params: dict[str, str | int | float] | None = None
    if worst != "ok":
        if worst_pct is not None:
            detail = f"{worst_name}: {worst_pct}% used"
            detail_code = "disk.worst_mount"
            detail_params = {"name": worst_name, "pct": worst_pct}
        else:
            detail = worst_name
            detail_code = "disk.worst_mount_unknown"
            detail_params = {"name": worst_name}
    return HealthComponent(
        name="disk",
        status=worst,
        detail=detail,
        detail_code=detail_code,
        detail_params=detail_params,
        value=worst_pct,
    )


def _scan_count(env_var: str, default: int) -> int:
    raw = os.getenv(env_var, "").strip()
    try:
        return int(raw) if raw else default
    except ValueError:
        log.warning(
            "admin.health.threshold_invalid", env_var=env_var, fell_back_to=default
        )
        return default


def _active_scans_warn() -> int:
    """Queued+running count at/above which the queue is flagged ``degraded``."""
    return _scan_count("HEALTH_ACTIVE_SCANS_WARN", 50)


def _active_scans_crit() -> int:
    """Queued+running count at/above which the queue is flagged ``down`` —
    a backlog this large almost always means stuck / zombie scans rather than
    legitimate load (worker concurrency is small)."""
    return _scan_count("HEALTH_ACTIVE_SCANS_CRIT", 200)


async def _probe_active_scans(session: AsyncSession) -> HealthComponent:
    stmt = select(func.count()).select_from(Scan).where(Scan.status.in_(("queued", "running")))
    count = int((await session.execute(stmt)).scalar_one())

    # A perpetually-large in-flight queue is a real operational signal (stuck
    # dispatch, dead workers, zombie scans), not "healthy". Classify against
    # env-tunable thresholds instead of always reporting ok.
    warn = _active_scans_warn()
    crit = _active_scans_crit()
    if count >= crit:
        status: HealthStatus = "down"
    elif count >= warn:
        status = "degraded"
    else:
        status = "ok"

    return HealthComponent(
        name="active_scans",
        status=status,
        detail=f"{count_noun(count, 'scan')} queued or running",
        detail_code="active_scans.count",
        detail_params={"count": count},
        value=count,
    )


async def _probe_last_24h_errors(session: AsyncSession) -> HealthComponent:
    # The same window as the diagnostics file, by the database's clock.
    cutoff = func.now() - timedelta(hours=24)
    # A scan that could not be put on the queue failed without ever running,
    # and its row has no ``completed_at``.
    ended = func.coalesce(Scan.completed_at, Scan.created_at)
    stmt = select(func.count()).select_from(Scan).where(Scan.status == "failed", ended >= cutoff)
    return judge_last_24h_errors(int((await session.execute(stmt)).scalar_one()))


def judge_last_24h_errors(count: int) -> HealthComponent:
    # No fixed threshold — the operator decides what "too many" means. We
    # report ok for any count and surface the number; the UI colours the
    # card based on local heuristics if it wants to.
    return HealthComponent(
        name="last_24h_errors",
        status="ok",
        detail=f"{count} failed {noun(count, 'scan')} in the last 24h",
        detail_code="last_24h_errors.count",
        detail_params={"count": count},
        value=count,
    )


#: A repost run older than this reads as stale: the beat runs it every five
#: minutes, so three missed runs (unit 4-13).
GATE_VERDICT_REPOST_STALE_MINUTES = 15


def read_repost_run() -> datetime | None:
    from services.gate_verdict_triggers import last_repost_run

    return last_repost_run()


def _probe_gate_verdict_repost() -> HealthComponent:
    try:
        return judge_repost(read_repost_run())
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.health.gate_verdict_repost_failed", error_type=type(exc).__name__)
        return HealthComponent(
            name="gate_verdict_repost",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )


def judge_repost(last: datetime | None) -> HealthComponent:
    """When the gate verdict repost beat last finished a run. Without it a
    status whose post timed out or failed stays wrong on the code host, so a
    run older than :data:`GATE_VERDICT_REPOST_STALE_MINUTES` (or none in the
    last day) is ``degraded``. Shown only while ``GATE_VERDICTS_ENABLED`` is
    on."""
    if last is None:
        return HealthComponent(
            name="gate_verdict_repost",
            status="degraded",
            detail="No repost run in the last day",
            detail_code="gate_verdict_repost.never",
            value=None,
        )
    minutes = max(int((_now() - last).total_seconds() // 60), 0)
    stale = minutes >= GATE_VERDICT_REPOST_STALE_MINUTES
    return HealthComponent(
        name="gate_verdict_repost",
        status="degraded" if stale else "ok",
        detail=f"Last repost run {minutes} min ago",
        detail_code="gate_verdict_repost.stale" if stale else "gate_verdict_repost.last_run",
        detail_params={"count": minutes},
        value=minutes,
    )


def _probe_worker_build() -> HealthComponent:
    """Whether the scan workers reach ``worker-build``, which runs the build
    tools of in-process source scans and the reachability analysis. The API
    cannot ask it: only the scan workers share a network with it, so they
    report what they see (``tasks.build_worker_report``)."""
    from services.build_worker_status import last_report

    report = last_report()
    if report is None:
        return HealthComponent(
            name="worker_build",
            status="degraded",
            detail="no scan worker has reported on worker-build in the last minutes",
            detail_code="worker_build.no_report",
            value=None,
        )
    if report.answering == 0:
        # Without it every in-process source scan fails; under the BomLens
        # engine only the reachability analysis is missing.
        needed = scan_engine() == "inprocess"
        return HealthComponent(
            name="worker_build",
            status="down" if needed else "degraded",
            detail=(
                "worker-build does not answer: in-process source scans fail"
                if needed
                else "worker-build does not answer: Go reachability is not analysed"
            ),
            detail_code="worker_build.missing_scans" if needed else "worker_build.missing",
            value=0,
        )
    return HealthComponent(
        name="worker_build",
        status="ok",
        detail=f"{count_noun(report.answering, 'build worker')} answered",
        detail_code="worker_build.answering",
        detail_params={"count": report.answering},
        value=report.answering,
    )


async def _probe_vulnerability_rematch(session: AsyncSession) -> HealthComponent:
    """Current results the vulnerability rematch is behind on. Their findings
    miss the CVEs published since, and nothing else says so."""
    counts = await rematch_queue.rematch_state_counts(session)
    lost = await rematch_queue.stored_sboms_lost(session, counts)
    lost_uploads = (
        await rematch_queue.lost_uploads(session) if counts[rematch_queue.STATE_NO_SBOM] else 0
    )
    overdue = counts[rematch_queue.STATE_OVERDUE]
    failing = counts[rematch_queue.STATE_FAILING]
    no_sbom = counts[rematch_queue.STATE_NO_SBOM]
    total = overdue + failing + counts[rematch_queue.STATE_CURRENT]
    params: dict[str, str | int | float] = {
        "count": total,
        "overdue": overdue,
        "failing": failing,
        "no_sbom": no_sbom,
    }
    if lost:
        return HealthComponent(
            name="vulnerability_rematch",
            status="degraded",
            detail=(
                f"No scan can be matched: {no_sbom} without a stored SBOM. "
                "Check that the workspace volume is mounted and was restored"
            ),
            detail_code="vulnerability_rematch.no_sbom",
            detail_params=params,
            value=no_sbom,
        )
    # A queue that is behind is said first; the row is degraded either way.
    if lost_uploads and not rematch_queue.needs_attention(counts):
        return HealthComponent(
            name="vulnerability_rematch",
            status="degraded",
            detail=(
                f"The stored original of {count_noun(lost_uploads, 'upload')} is gone. "
                "Upload it again, or restore the workspace"
            ),
            detail_code="vulnerability_rematch.upload_lost",
            detail_params={"count": lost_uploads},
            value=lost_uploads,
        )
    # Each said part has its name in the code, which picks the translation.
    said: list[tuple[str, str]] = []
    if overdue:
        said.append(
            ("overdue", f"{overdue} of {count_noun(total, 'scan')} waiting too long for a match")
        )
    if failing:
        said.append(("failing", f"{failing} of {count_noun(total, 'scan')} could not be matched"))
    if not said:
        said.append(("up_to_date", f"{count_noun(total, 'scan')} up to date"))
    if no_sbom:
        said.append(("no_sbom", f"{no_sbom} without a stored SBOM"))
    detail = ", ".join(text for _, text in said)
    if overdue:
        detail += ". If this lasts, check the beat, then raise VULN_REMATCH_BATCH_SIZE"
    return HealthComponent(
        name="vulnerability_rematch",
        status="degraded" if rematch_queue.needs_attention(counts) else "ok",
        detail=detail,
        detail_code=f"vulnerability_rematch.{'_and_'.join(name for name, _ in said)}",
        detail_params=params,
        value=overdue + failing,
    )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


#: Longer than any blocking probe's own socket timeouts add up to.
PROBE_BUDGET_SECONDS = 5.0
#: One database read may take this long, and all of them together this long.
DATABASE_READ_SECONDS = 5.0
DATABASE_TOTAL_SECONDS = 10.0


async def _ask(
    name: checks.ComponentName, read: Callable[[], T], *, when: bool = True
) -> T | Exception:
    """What a blocking read returned, or why it could not be read.

    ``when`` is false once Redis has not answered: the others would only wait
    for the same silence.
    """
    if not when:
        return ConnectionError("Redis did not answer")
    try:
        return await blocking_read(f"health.{name}", read, seconds=PROBE_BUDGET_SECONDS)
    except Exception as exc:  # noqa: BLE001 - includes the time limit
        log.warning("admin.health.probe_failed", probe=name, error_type=type(exc).__name__)
        return exc


async def _query(
    database: DatabaseReads,
    name: checks.ComponentName,
    read: Callable[[AsyncSession], Awaitable[T]],
) -> T | Exception:
    try:
        return await database.read(read)
    except Exception as exc:  # noqa: BLE001 - includes the time limit
        log.warning("admin.health.probe_failed", probe=name, error_type=type(exc).__name__)
        return exc


def _row(
    name: checks.ComponentName, answer: HealthComponent | Exception
) -> HealthComponent:
    return checks.unreadable(name, answer) if isinstance(answer, Exception) else answer


def _read_queues() -> dict[str, int]:
    """Every queue's length, the engine's included. Raises when unreadable."""
    from tasks.celery_app import _ENGINE_QUEUE

    return read_queue_lengths([*checks.queue_thresholds(), _ENGINE_QUEUE])


def _read_beat() -> BeatStatusOut:
    status = current_beat_status(_now())
    if status is None:
        raise ConnectionError("beat's notes could not be read")
    return status


async def _workers_row(
    database: DatabaseReads,
    replies: dict[str, list[dict[str, Any]]] | Exception,
    lengths: dict[str, int] | Exception,
    beat: BeatStatusOut | None,
) -> HealthComponent:
    if isinstance(replies, Exception):
        return checks.unreadable("celery", replies)
    needed = list(checks.queue_thresholds())
    idle_minutes = None
    if not replies and beat is not None and checks.workers_should_have_run(beat, _now()):
        window = beat.stale_after_seconds
        ran = await _query(
            database, "celery", lambda session: checks.read_ran_recently(session, window)
        )
        if ran is False:
            idle_minutes = window // 60
    return checks.judge_workers(
        replies,
        needed=needed,
        waiting=(
            None if isinstance(lengths, Exception) else sum(lengths[queue] for queue in needed)
        ),
        idle_minutes=idle_minutes,
    )


async def _engine_row(
    database: DatabaseReads, lengths: dict[str, int] | Exception
) -> HealthComponent:
    from tasks.celery_app import _ENGINE_QUEUE

    if isinstance(lengths, Exception):
        return checks.unreadable("engine", lengths)
    facts = await _query(database, "engine", checks.read_engine_facts)
    if isinstance(facts, Exception):
        return checks.unreadable("engine", facts)
    return checks.judge_engine(lengths[_ENGINE_QUEUE], facts)


async def _collect() -> SystemHealthOut:
    redis = _row("redis", await _ask("redis", _probe_redis))
    answers = redis.status == "ok"
    volumes, replies, worker_build, beat, lengths = await asyncio.gather(
        read_volumes(),
        _ask("celery", ask_workers, when=answers),
        _ask("worker_build", _probe_worker_build, when=answers),
        _ask("beat", _read_beat, when=answers),
        _ask("queues", _read_queues, when=answers),
    )
    beat_status = None if isinstance(beat, Exception) else beat
    destination = audit_export_url()

    async with DatabaseReads(
        each=DATABASE_READ_SECONDS, total=DATABASE_TOTAL_SECONDS
    ) as database:

        async def query(
            name: checks.ComponentName, probe: Callable[[AsyncSession], Awaitable[HealthComponent]]
        ) -> HealthComponent:
            return _row(name, await _query(database, name, probe))

        # Clients read rows by position: put a new one after these.
        components = [
            await _probe_postgres(database),
            redis,
            await _workers_row(database, replies, lengths, beat_status),
            _probe_disk(volumes),
            await query("active_scans", _probe_active_scans),
            await query("last_24h_errors", _probe_last_24h_errors),
            await query("vulnerability_rematch", _probe_vulnerability_rematch),
            (
                checks.unreadable("beat", beat)
                if isinstance(beat, Exception)
                else checks.judge_beat(beat, _now())
            ),
            await query("backup", checks.probe_backup),
            await query("migrations", checks.probe_migrations),
            (
                checks.unreadable("queues", lengths)
                if isinstance(lengths, Exception)
                else checks.judge_queues(lengths)
            ),
        ]
        if checks.engine_in_use():
            components.append(await _engine_row(database, lengths))
        if destination is not None:
            started = beat_status.started_at if beat_status else None
            components.append(
                await query(
                    "audit_export",
                    lambda session: checks.probe_audit_export(
                        session, destination=destination, beat_started_at=started
                    ),
                )
            )
    if gate_verdicts_enabled():
        components.append(
            _row(
                "gate_verdict_repost",
                await _ask("gate_verdict_repost", _probe_gate_verdict_repost, when=answers),
            )
        )
    # Last, so that the rows before it keep their place for scripts that read by position.
    components.append(_row("worker_build", worker_build))
    return SystemHealthOut(components=components, updated_at=_now())


#: The run that is under way, which later callers join.
_run: asyncio.Task[SystemHealthOut] | None = None


async def get_system_health() -> SystemHealthOut:
    """Run every probe and return the aggregated payload.

    One run at a time per process: any number of admins polling a broken
    installation cost it one set of reads. The run goes on when the caller
    that started it leaves, since others may be waiting, and it ends by itself
    within its limits.
    """
    global _run
    if _run is None or _run.done() or _run.get_loop() is not asyncio.get_running_loop():
        _run = asyncio.create_task(_collect())
    return await asyncio.shield(_run)


__all__ = [
    "ask_workers",
    "get_system_health",
    "judge_repost",
    "ping_redis",
    "read_repost_run",
    "redis_client",
]
