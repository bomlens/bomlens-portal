# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Asking for stored gate verdicts to be re-evaluated (stage 4, unit 4-13,
G5-4). The re-evaluation itself is ``services.gate_verdict_reevaluation``.

A change that can move a gate's result asks, once its transaction commits,
for the open head verdicts of the projects it reaches to be computed again
(:func:`request_reevaluation_after_commit`): an exception approved, revoked
or past its last day; a policy, a not-applicable declaration or an
organisation setting written, directly or by an applied change request; a
person's verdict or status on a finding; a rematch of a scan; a baseline
source switched or a baseline upload key designated or revoked.

Writes made through the ORM on :data:`WATCHED_TABLES` are seen by a listener
on every session (:func:`_note_watched_writes`), so a new write path to
those tables needs nothing more. Writes made with Core statements (finding
statuses and verdicts, the exception expiry, a baseline source switch) and
the rematch call the request functions where they happen.

Kept free of imports beyond SQLAlchemy and the settings: ``main`` and
``tasks.celery_app`` import it, so the listener is installed in the API, the
workers and the beat.

A request names what it reaches: projects, groups (a group's row reaches the
projects of its subtree), organisations, or everything. Requests are merged
in Redis for :data:`COLLAPSE_SECONDS` (:func:`_send`): the first schedules one
trigger task that far ahead, later ones only add what they reach, and the
task takes the merged set when it runs, so a burst of saves or a rematch run
over many scans makes one task. Without Redis a request goes on its own.

Nothing is sent while ``GATE_VERDICTS_ENABLED`` is off, and the listener
returns before it reads the setting when the flush touched no watched table.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy import event, inspect
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from core.config import gate_verdicts_enabled, redis_url

log = structlog.get_logger("services.gate_verdict_triggers")

#: The trigger task (``tasks.gate_verdict_repost``).
REEVALUATE_TASK = "trustedoss.gate_verdict_reevaluate"
#: How long requests are merged before the one task they share runs.
COLLAPSE_SECONDS = 60
_REDIS_PREFIX = "bomlens:gate_verdict_reevaluate"
#: Set while a merged task is scheduled; the task deletes it when it starts.
SCHEDULED_KEY = f"{_REDIS_PREFIX}:scheduled"
#: What the scheduled task will take: sets of ids and causes, and a flag for
#: everything.
PENDING_KEYS = {
    "project_ids": f"{_REDIS_PREFIX}:projects",
    "group_ids": f"{_REDIS_PREFIX}:groups",
    "organization_ids": f"{_REDIS_PREFIX}:organizations",
    "causes": f"{_REDIS_PREFIX}:causes",
}
EVERYTHING_KEY = f"{_REDIS_PREFIX}:everything"
#: A pending set outlives a lost task by this much at most; the safety net
#: covers what it held.
_PENDING_TTL_SECONDS = 24 * 3600
_REDIS_TIMEOUT_SECONDS = 1.0


@dataclass(frozen=True)
class Watch:
    """Which writes of a watched table can move a result."""

    #: The column naming the one project a row reaches.
    project_column: str | None
    #: Whether a new row counts (a new organisation has no project yet).
    inserts: bool = True
    #: Whether a deleted row counts (a deleted project has no open verdict).
    deletes: bool = True
    #: An update counts only when one of these changed; None: any column.
    fields: tuple[str, ...] | None = None
    #: A row of a group reaches the projects of that group's subtree.
    group_column: str | None = None
    #: A row without a group (or project) reaches its organisation's projects.
    organization_column: str | None = None


_POLICY = Watch(None, group_column="group_id", organization_column="organization_id")

#: Tables whose ORM writes can change a gate's result.
WATCHED_TABLES: dict[str, Watch] = {
    # A new exception counts only when it is in force (see _matters); a
    # request nobody decided yet releases nothing.
    "finding_exceptions": Watch("project_id", fields=("status", "expires_on", "approved_at")),
    "security_check_policies": _POLICY,
    "gate_policies": _POLICY,
    "license_policies": _POLICY,
    "group_license_exceptions": Watch(None, group_column="group_id"),
    # The organisation's settings hold the gate policy floor.
    "organizations": Watch(None, inserts=False, fields=("settings",), organization_column="id"),
    # A project or group moved to another group comes under that group's
    # policies: the moved project, or the moved group's subtree.
    "projects": Watch("id", inserts=False, deletes=False, fields=("group_id",)),
    "groups": Watch(
        None, inserts=False, deletes=False, fields=("parent_group_id",), group_column="id"
    ),
    "project_security_check_settings": Watch("project_id"),
    "project_security_check_baseline_keys": Watch("project_id"),
    # A release deletes it, and the scans judged on copies of it with it. New
    # evidence changes no scan that has finished.
    "source_match_evidence": Watch("project_id", inserts=False, fields=()),
}
_EXCEPTION_IN_FORCE = "approved"
_PENDING_KEY = "gate_verdict_reevaluation_pending"


@dataclass
class Reach:
    """What one or more requests reach."""

    everything: bool = False
    projects: set[uuid.UUID] = field(default_factory=set)
    groups: set[uuid.UUID] = field(default_factory=set)
    organizations: set[uuid.UUID] = field(default_factory=set)

    def __bool__(self) -> bool:
        return self.everything or bool(self.projects or self.groups or self.organizations)

    def add(self, other: Reach) -> None:
        self.everything |= other.everything
        self.projects |= other.projects
        self.groups |= other.groups
        self.organizations |= other.organizations


def _ids(values: Iterable[uuid.UUID]) -> list[str]:
    return sorted({str(v) for v in values})


def request_reevaluation(
    project_ids: Iterable[uuid.UUID] | None,
    *,
    cause: str,
    group_ids: Iterable[uuid.UUID] = (),
    organization_ids: Iterable[uuid.UUID] = (),
) -> None:
    """Ask for the trigger task for ``project_ids`` (None: every project),
    the projects under ``group_ids`` and those of ``organization_ids``.
    Nothing while ``GATE_VERDICTS_ENABLED`` is off or nothing is named.
    Never raises: a broker that is down leaves the heads to the safety net
    beat."""
    if not gate_verdicts_enabled():
        return
    kwargs: dict[str, Any] = {
        "project_ids": _ids(project_ids) if project_ids is not None else None,
        "cause": cause,
    }
    groups, organizations = _ids(group_ids), _ids(organization_ids)
    if groups:
        kwargs["group_ids"] = groups
    if organizations:
        kwargs["organization_ids"] = organizations
    if kwargs["project_ids"] is not None and not (kwargs["project_ids"] or groups or organizations):
        return
    try:
        _send(kwargs)
    except Exception:  # noqa: BLE001 - the safety net catches up
        log.warning("gate_verdict.reevaluate_enqueue_failed", cause=cause, exc_info=True)


def _redis() -> Any:
    import redis as _redis_lib

    return _redis_lib.Redis.from_url(
        redis_url(),
        decode_responses=True,
        socket_timeout=_REDIS_TIMEOUT_SECONDS,
        socket_connect_timeout=_REDIS_TIMEOUT_SECONDS,
    )


def _send(kwargs: dict[str, Any]) -> None:
    """Merge the request into the pending set and schedule the one task
    that takes it, unless one is scheduled already. Without Redis the task
    goes at once with this request alone. The test suite replaces this
    (conftest)."""
    from tasks.celery_app import celery_app

    try:
        client = _redis()
        pipe = client.pipeline(transaction=True)
        for name in ("project_ids", "group_ids", "organization_ids"):
            if kwargs.get(name):
                pipe.sadd(PENDING_KEYS[name], *kwargs[name])
        if kwargs["project_ids"] is None:
            pipe.set(EVERYTHING_KEY, "1")
        pipe.sadd(PENDING_KEYS["causes"], kwargs["cause"])
        for key in (*PENDING_KEYS.values(), EVERYTHING_KEY):
            pipe.expire(key, _PENDING_TTL_SECONDS)
        pipe.execute()
        scheduled = bool(client.set(SCHEDULED_KEY, "1", nx=True, ex=COLLAPSE_SECONDS))
    except Exception:  # noqa: BLE001 - Redis down: send this one alone
        log.warning("gate_verdict.reevaluate_merge_unavailable", exc_info=True)
        celery_app.send_task(REEVALUATE_TASK, kwargs=kwargs)
        return
    if not scheduled:
        return  # the scheduled task takes this request too
    try:
        celery_app.send_task(REEVALUATE_TASK, kwargs={"pending": True}, countdown=COLLAPSE_SECONDS)
    except Exception:
        client.delete(SCHEDULED_KEY)  # let the next request schedule it
        raise


#: Moves the pending keys (KEYS[1..n]) to the run's processing keys
#: (KEYS[n+1..2n]) in one step, unless the run holds processing keys
#: already (a redelivered task: it does that work first, and leaves what
#: is pending to the task that pending work scheduled). Returns 1 when the
#: processing keys were there before.
_TAKE_SCRIPT = """
local n = #KEYS / 2
for i = 1, n do
  if redis.call('EXISTS', KEYS[n + i]) == 1 then return 1 end
end
for i = 1, n do
  if redis.call('EXISTS', KEYS[i]) == 1 then
    redis.call('RENAME', KEYS[i], KEYS[n + i])
    redis.call('EXPIRE', KEYS[n + i], ARGV[1])
  end
end
return 0
"""


def _processing_keys(run_id: str) -> tuple[list[str], str]:
    sets = [f"{key}:processing:{run_id}" for key in PENDING_KEYS.values()]
    return sets, f"{EVERYTHING_KEY}:processing:{run_id}"


def take_pending(run_id: str) -> dict[str, Any] | None:
    """What the merged requests reach (the scheduled task's first step),
    moved to processing keys of the run ``run_id`` (the task id) that
    :func:`finish_pending` deletes once the run succeeded. A task the
    broker delivers again after a crash (``task_acks_late``) finds its
    processing keys and runs that work again. The scheduled flag goes
    first, so a request that arrives while this runs schedules a task of
    its own instead of being left behind. None when nothing is pending."""
    client = _redis()
    client.delete(SCHEDULED_KEY)
    sets, everything_key = _processing_keys(run_id)
    pending = [*PENDING_KEYS.values(), EVERYTHING_KEY]
    client.eval(
        _TAKE_SCRIPT, 2 * len(pending), *pending, *sets, everything_key, _PENDING_TTL_SECONDS
    )
    pipe = client.pipeline(transaction=True)
    for key in sets:
        pipe.smembers(key)
    pipe.get(everything_key)
    *members, everything = pipe.execute()
    taken = dict(zip(PENDING_KEYS, (sorted(s) for s in members), strict=True))
    causes = taken.pop("causes")
    if not (everything or any(taken.values())):
        return None
    return {
        "project_ids": None if everything else taken["project_ids"],
        "group_ids": taken["group_ids"],
        "organization_ids": taken["organization_ids"],
        "cause": ",".join(causes) or "unspecified",
    }


def finish_pending(run_id: str) -> None:
    """The run ``run_id`` did the work :func:`take_pending` gave it."""
    sets, everything_key = _processing_keys(run_id)
    _redis().delete(*sets, everything_key)


#: When the repost beat last finished a run (ISO 8601, UTC), for the admin
#: health panel (``admin_health_service``).
REPOST_LAST_RUN_KEY = "bomlens:gate_verdict_repost:last_run"
#: Kept a day: a beat stopped longer reads as never run, which it is not
#: quite, but stale either way.
_LAST_RUN_TTL_SECONDS = 24 * 3600


def record_repost_run(at: datetime) -> None:
    """Note that a repost run finished at ``at``. Never raises."""
    try:
        _redis().set(REPOST_LAST_RUN_KEY, at.isoformat(), ex=_LAST_RUN_TTL_SECONDS)
    except Exception:  # noqa: BLE001 - the panel shows it stale; the run did its work
        log.warning("gate_verdict.repost_last_run_unrecorded", exc_info=True)


def last_repost_run() -> datetime | None:
    """When the repost beat last finished a run, None if not within a day.
    Raises when Redis cannot be read."""
    value = _redis().get(REPOST_LAST_RUN_KEY)
    return datetime.fromisoformat(value) if value else None


def request_reevaluation_after_commit(
    session: Session | AsyncSession,
    project_ids: Iterable[uuid.UUID] | None,
    *,
    cause: str,
    group_ids: Iterable[uuid.UUID] = (),
    organization_ids: Iterable[uuid.UUID] = (),
) -> None:
    """Send the trigger task once the session's top-level transaction
    commits, and only then. The requests of one transaction go as one: a
    request for every project wins over lists. A released savepoint is not
    that commit, and a rolled back or closed transaction drops them, so a
    later, unrelated commit on the session never sends them."""
    if not gate_verdicts_enabled():
        return
    sync = session.sync_session if isinstance(session, AsyncSession) else session
    reach = Reach(
        everything=project_ids is None,
        projects=set(project_ids or ()),
        groups=set(group_ids),
        organizations=set(organization_ids),
    )
    _remember(sync, reach, cause)


def _remember(session: Session, reach: Reach, cause: str) -> None:
    pending: dict[str, Any] | None = session.info.get(_PENDING_KEY)
    if pending is None:
        pending = session.info[_PENDING_KEY] = {"reach": Reach(), "causes": set()}
        if not event.contains(session, "after_commit", _send_pending):
            event.listen(session, "after_commit", _send_pending)
            event.listen(session, "after_transaction_end", _drop_on_end)
    pending["reach"].add(reach)
    pending["causes"].add(cause)


def _send_pending(session: Session) -> None:
    if session.in_nested_transaction():
        return  # a savepoint was released; the transaction goes on
    pending: dict[str, Any] | None = session.info.pop(_PENDING_KEY, None)
    if not pending or not pending["reach"]:
        return
    reach: Reach = pending["reach"]
    cause = ",".join(sorted(pending["causes"]))
    if reach.everything:
        request_reevaluation(None, cause=cause)
    else:
        request_reevaluation(
            reach.projects,
            cause=cause,
            group_ids=reach.groups,
            organization_ids=reach.organizations,
        )


def _drop_on_end(session: Session, transaction: Any) -> None:
    # A top-level transaction that ends without a commit (a rollback, a
    # failed commit, a close) leaves nothing behind for the next one. A
    # savepoint rolled back keeps what was noted: re-evaluating once too
    # often changes nothing.
    if transaction.parent is None and not transaction.nested:
        session.info.pop(_PENDING_KEY, None)


def _matters(obj: object, table: str, watch: Watch, kind: str) -> bool:
    if kind == "delete":
        return watch.deletes
    if kind == "insert":
        if table == "finding_exceptions":
            return getattr(obj, "status", None) == _EXCEPTION_IN_FORCE
        return watch.inserts
    if watch.fields is None:
        return True
    state = inspect(obj)
    assert state is not None
    return any(state.attrs[name].history.has_changes() for name in watch.fields)


def _values(obj: object, column: str) -> set[uuid.UUID]:
    """The column's value, and the one it had when the flush changed it (a
    policy moved to another group reaches both)."""
    found = {getattr(obj, column, None)}
    state = inspect(obj)
    if state is not None and column in state.attrs:
        found.update(state.attrs[column].history.deleted)
    return {v for v in found if v is not None}


def _reach_of(obj: object, watch: Watch) -> Reach:
    if watch.project_column is not None:
        projects = _values(obj, watch.project_column)
        if projects:
            return Reach(projects=projects)
    if watch.group_column is not None:
        groups = _values(obj, watch.group_column)
        if groups and getattr(obj, watch.group_column, None) is not None:
            return Reach(groups=groups)
    if watch.organization_column is not None:
        organizations = _values(obj, watch.organization_column)
        if organizations:
            return Reach(organizations=organizations)
    return Reach(everything=True)


@event.listens_for(Session, "after_flush")
def _note_watched_writes(session: Session, _context: Any) -> None:
    """Ask for a re-evaluation, after the commit, when a flush wrote a
    watched row (see the module text)."""
    reach = Reach()
    causes: set[str] = set()
    written = (
        *((obj, "insert") for obj in session.new),
        *((obj, "update") for obj in session.dirty),
        *((obj, "delete") for obj in session.deleted),
    )
    for obj, kind in written:
        table = getattr(type(obj), "__tablename__", None)
        if table not in WATCHED_TABLES:
            continue
        if kind == "update" and not session.is_modified(obj):
            continue
        watch = WATCHED_TABLES[table]
        if not _matters(obj, table, watch, kind):
            continue
        causes.add(f"{table}_write")
        reach.add(_reach_of(obj, watch))
    if not causes or not gate_verdicts_enabled():
        return
    _remember(session, reach, ",".join(sorted(causes)))


__all__ = [
    "COLLAPSE_SECONDS",
    "REPOST_LAST_RUN_KEY",
    "REEVALUATE_TASK",
    "WATCHED_TABLES",
    "Reach",
    "Watch",
    "last_repost_run",
    "record_repost_run",
    "request_reevaluation",
    "request_reevaluation_after_commit",
    "finish_pending",
    "take_pending",
]
