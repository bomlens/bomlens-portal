# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Re-evaluation and repost of stored gate verdicts (stage 4, unit 4-13,
G5-4): which head verdicts to look at again, and the runs of the two tasks
in ``tasks.gate_verdict_repost``. A head is computed again by
``gate_verdict_posting.reevaluate_head`` and posted again by
``gate_verdict_posting.repost_head``; what asks for a re-evaluation is
``services.gate_verdict_triggers``.

* Trigger run (:func:`reevaluate_projects`): the open heads of the projects
  a change reached, in key order, a chunk at a time. A head whose result is
  the same is not posted again.
* Beat run (:func:`run_repost_sweep`, every five minutes). Heads whose post
  is ``unknown`` or ``failed`` are posted again with a growing wait
  (:func:`retry_wait_seconds`); a post that may still land waits out its
  settle window (``gate_verdict_posting.SETTLE_SECONDS``) inside
  ``repost_head``. Then the :data:`SAFETY_NET_BATCH` open heads whose result
  was computed longest ago are re-evaluated: this catches a change no
  trigger announced (an exception reaching its last day before the daily
  expiry sweep runs) and a trigger lost with the broker.
* Open heads: the head of the key, its project not archived, created within
  ``GATE_VERDICT_REPOST_WINDOW_DAYS`` (D4-13), the window retention pins
  evidence for. A re-evaluation that writes a new head starts the window
  again for that commit.

Both runs do nothing while ``GATE_VERDICTS_ENABLED`` is off.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import httpx
import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import and_, func, literal, or_, select, tuple_, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from core.config import gate_verdict_repost_window_days, gate_verdicts_enabled
from models import Project
from models.auth import Group
from models.gate_verdict import GateVerdict
from services.gate_verdict_posting import (
    REPOST_STATES,
    SETTLE_SECONDS,
    AdapterFactory,
    PublisherResolver,
    VerdictBusy,
    reevaluate_head,
    repost_head,
)

log = structlog.get_logger("services.gate_verdict_reevaluation")

#: Open heads the safety net re-evaluates per run, oldest result first.
SAFETY_NET_BATCH = 50
#: Heads due a repost read per run.
REPOST_BATCH = 200
#: Heads a trigger run reads per chunk.
TRIGGER_BATCH = 500
#: The longest a run starts heads for (seconds). One head can take the
#: head lock wait (10 s) plus a post (6 s) after it, so a run ends well
#: inside the task's soft time limit (``tasks.celery_app``).
RUN_SECONDS = 120.0
#: The beat run's two parts each have their own budget, so reposts that
#: use theirs up never starve the safety net (which recovers a lost
#: trigger). Together they stay inside the task's soft time limit.
REPOST_SECONDS = 90.0
SAFETY_NET_SECONDS = 90.0
#: The longest wait between two reposts of a head (seconds).
RETRY_MAX_SECONDS = 6 * 3600
#: Attempts past which the wait no longer doubles.
_RETRY_DOUBLINGS = 10


# ---------------------------------------------------------------------------
# Which heads
# ---------------------------------------------------------------------------


@dataclass(frozen=True, order=True)
class HeadKey:
    project_id: uuid.UUID
    commit_sha: str
    status_name: str

    def as_list(self) -> list[str]:
        return [str(self.project_id), self.commit_sha, self.status_name]

    @classmethod
    def from_list(cls, value: list[str]) -> HeadKey:
        return cls(uuid.UUID(value[0]), value[1], value[2])


def _open(now: datetime) -> Any:
    cutoff = now - timedelta(days=gate_verdict_repost_window_days())
    return and_(
        GateVerdict.is_head.is_(True),
        GateVerdict.window_open(cutoff),
        Project.archived_at.is_(None),
    )


def _keys(rows: Iterable[Any]) -> list[HeadKey]:
    return [HeadKey(r.project_id, r.commit_sha, r.status_name) for r in rows]


async def open_heads(
    session: AsyncSession,
    *,
    now: datetime,
    project_ids: Iterable[uuid.UUID] | None = None,
    after: HeadKey | None = None,
    limit: int = TRIGGER_BATCH,
) -> list[HeadKey]:
    """Open heads of ``project_ids`` (None: every project) in key order,
    after ``after``."""
    statement = (
        select(GateVerdict.project_id, GateVerdict.commit_sha, GateVerdict.status_name)
        .join(Project, Project.id == GateVerdict.project_id)
        .where(_open(now))
        .order_by(GateVerdict.project_id, GateVerdict.commit_sha, GateVerdict.status_name)
        .limit(limit)
    )
    if project_ids is not None:
        statement = statement.where(GateVerdict.project_id.in_(list(project_ids)))
    if after is not None:
        statement = statement.where(
            tuple_(GateVerdict.project_id, GateVerdict.commit_sha, GateVerdict.status_name)
            > tuple_(
                literal(after.project_id, GateVerdict.project_id.type),
                literal(after.commit_sha),
                literal(after.status_name),
            )
        )
    return _keys((await session.execute(statement)).all())


async def stale_heads(
    session: AsyncSession, *, now: datetime, limit: int | None = None
) -> list[HeadKey]:
    """The open heads whose result was computed longest ago,
    :data:`SAFETY_NET_BATCH` of them unless ``limit`` says."""
    limit = SAFETY_NET_BATCH if limit is None else limit
    computed = func.coalesce(GateVerdict.evaluated_at, GateVerdict.created_at)
    statement = (
        select(GateVerdict.project_id, GateVerdict.commit_sha, GateVerdict.status_name)
        .join(Project, Project.id == GateVerdict.project_id)
        .where(_open(now))
        .order_by(computed, GateVerdict.id)
        .limit(limit)
    )
    return _keys((await session.execute(statement)).all())


def retry_wait_seconds(attempts: int) -> int:
    """How long after its last attempt a head's post is tried again: the
    settle window, doubled for each attempt after the first, at most
    :data:`RETRY_MAX_SECONDS`."""
    doublings = min(max(attempts - 1, 0), _RETRY_DOUBLINGS)
    return int(min(SETTLE_SECONDS * 2**doublings, RETRY_MAX_SECONDS))


async def heads_to_repost(
    session: AsyncSession, *, now: datetime, limit: int = REPOST_BATCH
) -> list[HeadKey]:
    """Open heads whose post is ``unknown`` or ``failed`` and whose wait
    (:func:`retry_wait_seconds`) has passed, the longest waiting first. A
    head never sent (no attempt time) is due at once."""
    doublings = func.least(func.greatest(GateVerdict.delivery_attempts - 1, 0), _RETRY_DOUBLINGS)
    wait = func.least(SETTLE_SECONDS * func.power(2, doublings), RETRY_MAX_SECONDS)
    due = GateVerdict.delivery_attempted_at <= now - func.make_interval(0, 0, 0, 0, 0, 0, wait)
    statement = (
        select(GateVerdict.project_id, GateVerdict.commit_sha, GateVerdict.status_name)
        .join(Project, Project.id == GateVerdict.project_id)
        .where(
            _open(now),
            GateVerdict.delivery_state.in_(sorted(REPOST_STATES)),
            or_(GateVerdict.delivery_attempted_at.is_(None), due),
        )
        .order_by(GateVerdict.delivery_attempted_at.asc().nulls_first(), GateVerdict.id)
        .limit(limit)
    )
    return _keys((await session.execute(statement)).all())


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------


@dataclass
class RunSummary:
    reposted: int = 0
    unchanged: int = 0
    changed: int = 0
    skipped: int = 0
    busy: int = 0
    failed: int = 0
    #: Heads not started because the run's time was up.
    remaining: list[HeadKey] = field(default_factory=list)
    #: The last head started: the cursor of the next trigger chunk.
    last: HeadKey | None = None

    def as_dict(self) -> dict[str, int]:
        return {
            "reposted": self.reposted,
            "unchanged": self.unchanged,
            "changed": self.changed,
            "skipped": self.skipped,
            "busy": self.busy,
            "failed": self.failed,
            "remaining": len(self.remaining),
        }


@dataclass(frozen=True)
class Seams:
    """The code host seams, for tests."""

    resolver: PublisherResolver | None = None
    adapter_factory: AdapterFactory | None = None
    http_client: httpx.AsyncClient | None = None


async def _now(engine: AsyncEngine) -> datetime:
    async with engine.connect() as connection:
        value = await connection.scalar(select(func.now()))
    assert isinstance(value, datetime)
    return value


async def _each(
    keys: list[HeadKey],
    summary: RunSummary,
    *,
    deadline: float,
    work: Any,
    kind: str,
    on_failure: Callable[[HeadKey], Awaitable[None]] | None = None,
) -> None:
    """Run ``work`` for each key, one at a time; one head's failure never
    stops the rest (``on_failure`` is told of it). The first key always runs,
    so a chain of runs moves on."""
    for index, key in enumerate(keys):
        if index > 0 and time.monotonic() >= deadline:
            summary.remaining = keys[index:]
            return
        summary.last = key
        try:
            await work(key)
        except SoftTimeLimitExceeded:
            raise
        except VerdictBusy:
            summary.busy += 1
            log.warning("gate_verdict.reevaluation_busy", kind=kind, project_id=str(key.project_id))
        except Exception as exc:  # noqa: BLE001 - one head must not stop the rest
            summary.failed += 1
            log.error(
                "gate_verdict.reevaluation_failed",
                kind=kind,
                project_id=str(key.project_id),
                commit_sha=key.commit_sha,
                error_type=type(exc).__name__,
            )
            if on_failure is not None:
                await on_failure(key)


async def _to_the_back(engine: AsyncEngine, key: HeadKey, started: datetime) -> None:
    """Move a head the safety net failed on behind the others: it takes the
    heads judged longest ago, so heads that keep failing would fill every
    batch. The note stays: this decided nothing. A head written since
    ``started`` is left alone."""
    try:
        async with AsyncSession(engine) as session:
            await session.execute(
                update(GateVerdict)
                .where(
                    GateVerdict.project_id == key.project_id,
                    GateVerdict.commit_sha == key.commit_sha,
                    GateVerdict.status_name == key.status_name,
                    GateVerdict.is_head.is_(True),
                    func.coalesce(GateVerdict.evaluated_at, GateVerdict.created_at) <= started,
                )
                .values(evaluated_at=func.now())
                .execution_options(synchronize_session=False)
            )
            await session.commit()
    except SoftTimeLimitExceeded:
        raise
    except Exception as exc:  # noqa: BLE001 - as in _each: the rest still runs
        log.warning(
            "gate_verdict.reevaluation_stamp_failed",
            project_id=str(key.project_id),
            commit_sha=key.commit_sha,
            error_type=type(exc).__name__,
        )


def _counter(summary: RunSummary, seams: Seams, engine: AsyncEngine, cause: str) -> Any:
    async def reevaluate(key: HeadKey) -> None:
        result = await reevaluate_head(
            engine,
            project_id=key.project_id,
            commit_sha=key.commit_sha,
            status_name=key.status_name,
            resolver=seams.resolver,
            adapter_factory=seams.adapter_factory,
            http_client=seams.http_client,
            cause=cause,
        )
        if result.outcome == "changed":
            summary.changed += 1
        elif result.outcome == "unchanged":
            summary.unchanged += 1
        else:
            summary.skipped += 1

    return reevaluate


async def projects_in_scope(
    session: AsyncSession,
    project_ids: Iterable[uuid.UUID],
    *,
    group_ids: Iterable[uuid.UUID] = (),
    organization_ids: Iterable[uuid.UUID] = (),
) -> list[uuid.UUID]:
    """``project_ids``, the projects of the subtrees of ``group_ids`` and
    those of ``organization_ids``, sorted."""
    found = set(project_ids)
    groups, organizations = list(set(group_ids)), list(set(organization_ids))
    reached = []
    if groups:
        reached.append(or_(Group.id.in_(groups), Group.path.overlap(groups)))
    if organizations:
        reached.append(Group.organization_id.in_(organizations))
    if reached:
        rows = await session.scalars(
            select(Project.id).join(Group, Group.id == Project.group_id).where(or_(*reached))
        )
        found.update(rows)
    return sorted(found, key=str)


async def reevaluate_projects(
    engine: AsyncEngine,
    project_ids: Iterable[uuid.UUID] | None,
    *,
    after: HeadKey | None = None,
    seams: Seams | None = None,
    run_seconds: float = RUN_SECONDS,
    cause: str = "unspecified",
) -> RunSummary:
    """One trigger chunk: the open heads of ``project_ids`` (None: every
    project) in key order after ``after``. Heads not reached in time, or
    past the chunk size, are in ``remaining`` for the next chunk. ``cause``
    goes to the audit rows of the verdicts it writes."""
    started = time.monotonic()
    summary = RunSummary()
    if not gate_verdicts_enabled():
        return summary
    seams = seams or Seams()
    ids = list(project_ids) if project_ids is not None else None
    async with AsyncSession(engine) as session:
        keys = await open_heads(
            session, now=await _now(engine), project_ids=ids, after=after, limit=TRIGGER_BATCH + 1
        )
    more = keys[TRIGGER_BATCH:]
    await _each(
        keys[:TRIGGER_BATCH],
        summary,
        deadline=started + run_seconds,
        work=_counter(summary, seams, engine, cause),
        kind="trigger",
    )
    if more and not summary.remaining:
        summary.remaining = more
    return summary


async def run_repost_sweep(
    engine: AsyncEngine,
    *,
    seams: Seams | None = None,
    repost_seconds: float = REPOST_SECONDS,
    safety_net_seconds: float = SAFETY_NET_SECONDS,
) -> RunSummary:
    """The beat run: reposts that are due, then the safety net batch, each
    in its own time budget. The safety net always starts: reposts left over
    wait for the next run (``remaining``)."""
    deadline = time.monotonic() + repost_seconds
    summary = RunSummary()
    if not gate_verdicts_enabled():
        return summary
    seams = seams or Seams()
    now = await _now(engine)
    async with AsyncSession(engine) as session:
        due = await heads_to_repost(session, now=now)

    async def repost(key: HeadKey) -> None:
        delivery = await repost_head(
            engine,
            project_id=key.project_id,
            commit_sha=key.commit_sha,
            status_name=key.status_name,
            resolver=seams.resolver,
            adapter_factory=seams.adapter_factory,
            http_client=seams.http_client,
        )
        if delivery is None:
            summary.skipped += 1
        else:
            summary.reposted += 1

    await _each(due, summary, deadline=deadline, work=repost, kind="repost")
    left = summary.remaining
    summary.remaining = []
    async with AsyncSession(engine) as session:
        stale = await stale_heads(session, now=now)
    await _each(
        stale,
        summary,
        deadline=time.monotonic() + safety_net_seconds,
        work=_counter(summary, seams, engine, "safety_net"),
        kind="safety_net",
        on_failure=lambda key: _to_the_back(engine, key, now),
    )
    summary.remaining = left + summary.remaining
    return summary


__all__ = [
    "REPOST_BATCH",
    "RETRY_MAX_SECONDS",
    "RUN_SECONDS",
    "REPOST_SECONDS",
    "SAFETY_NET_BATCH",
    "SAFETY_NET_SECONDS",
    "TRIGGER_BATCH",
    "HeadKey",
    "RunSummary",
    "Seams",
    "heads_to_repost",
    "open_heads",
    "projects_in_scope",
    "reevaluate_projects",
    "retry_wait_seconds",
    "run_repost_sweep",
    "stale_heads",
]
