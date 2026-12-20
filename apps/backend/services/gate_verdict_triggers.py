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

Nothing is sent while ``GATE_VERDICTS_ENABLED`` is off, and the listener
returns before it reads the setting when the flush touched no watched table.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import structlog
from sqlalchemy import event, inspect
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from core.config import gate_verdicts_enabled

log = structlog.get_logger("services.gate_verdict_triggers")

#: The trigger task (``tasks.gate_verdict_repost``).
REEVALUATE_TASK = "trustedoss.gate_verdict_reevaluate"


@dataclass(frozen=True)
class Watch:
    """Which writes of a watched table can move a result."""

    #: The column naming the one project a row reaches; None for a row of a
    #: group or of the organisation, which reaches every open head.
    project_column: str | None
    #: Whether a new row counts (a new organisation has no project yet).
    inserts: bool = True
    #: An update counts only when one of these changed; None: any column.
    fields: tuple[str, ...] | None = None


#: Tables whose ORM writes can change a gate's result.
WATCHED_TABLES: dict[str, Watch] = {
    # A new exception counts only when it is in force (see _matters); a
    # request nobody decided yet releases nothing.
    "finding_exceptions": Watch("project_id", fields=("status", "expires_on", "approved_at")),
    "security_check_policies": Watch(None),
    "gate_policies": Watch(None),
    "license_policies": Watch(None),
    # The organisation's settings hold the gate policy floor.
    "organizations": Watch(None, inserts=False, fields=("settings",)),
    "project_security_check_settings": Watch("project_id"),
    "project_security_check_baseline_keys": Watch("project_id"),
}
_EXCEPTION_IN_FORCE = "approved"
_PENDING_KEY = "gate_verdict_reevaluation_pending"


def request_reevaluation(project_ids: Iterable[uuid.UUID] | None, *, cause: str) -> None:
    """Send the trigger task now for ``project_ids`` (None: every project).
    Nothing while ``GATE_VERDICTS_ENABLED`` is off or the list is empty.
    Never raises: a broker that is down leaves the heads to the safety net
    beat."""
    if not gate_verdicts_enabled():
        return
    ids = sorted({str(p) for p in project_ids}) if project_ids is not None else None
    if ids is not None and not ids:
        return
    try:
        _send({"project_ids": ids, "cause": cause})
    except Exception:  # noqa: BLE001 - the safety net catches up
        log.warning("gate_verdict.reevaluate_enqueue_failed", cause=cause, exc_info=True)


def _send(kwargs: dict[str, Any]) -> None:
    """Queue the trigger task. The test suite replaces this (conftest)."""
    from tasks.celery_app import celery_app

    celery_app.send_task(REEVALUATE_TASK, kwargs=kwargs)


def request_reevaluation_after_commit(
    session: Session | AsyncSession, project_ids: Iterable[uuid.UUID] | None, *, cause: str
) -> None:
    """Send the trigger task once the session's top-level transaction
    commits, and only then. The requests of one transaction go as one: a
    request for every project wins over lists. A released savepoint is not
    that commit, and a rolled back or closed transaction drops them, so a
    later, unrelated commit on the session never sends them."""
    if not gate_verdicts_enabled():
        return
    sync = session.sync_session if isinstance(session, AsyncSession) else session
    _remember(sync, None if project_ids is None else set(project_ids), cause)


def _remember(session: Session, project_ids: set[uuid.UUID] | None, cause: str) -> None:
    pending: dict[str, Any] | None = session.info.get(_PENDING_KEY)
    if pending is None:
        pending = session.info[_PENDING_KEY] = {"projects": set(), "all": False, "causes": set()}
        if not event.contains(session, "after_commit", _send_pending):
            event.listen(session, "after_commit", _send_pending)
            event.listen(session, "after_rollback", _drop_pending)
            event.listen(session, "after_transaction_end", _drop_on_end)
    if project_ids is None:
        pending["all"] = True
    else:
        pending["projects"].update(project_ids)
    pending["causes"].add(cause)


def _send_pending(session: Session) -> None:
    if session.in_nested_transaction():
        return  # a savepoint was released; the transaction goes on
    pending: dict[str, Any] | None = session.info.pop(_PENDING_KEY, None)
    if not pending or not (pending["all"] or pending["projects"]):
        return
    request_reevaluation(
        None if pending["all"] else pending["projects"],
        cause=",".join(sorted(pending["causes"])),
    )


def _drop_pending(session: Session) -> None:
    if session.in_nested_transaction():
        return  # a savepoint rolled back; the transaction goes on
    session.info.pop(_PENDING_KEY, None)


def _drop_on_end(session: Session, transaction: Any) -> None:
    # A top-level transaction that ends without a commit leaves nothing
    # behind for the next one.
    if transaction.parent is None and not transaction.nested:
        session.info.pop(_PENDING_KEY, None)


def _matters(obj: object, table: str, watch: Watch, kind: str) -> bool:
    if kind == "delete":
        return True
    if kind == "insert":
        if table == "finding_exceptions":
            return getattr(obj, "status", None) == _EXCEPTION_IN_FORCE
        return watch.inserts
    if watch.fields is None:
        return True
    state = inspect(obj)
    assert state is not None
    return any(state.attrs[name].history.has_changes() for name in watch.fields)


@event.listens_for(Session, "after_flush")
def _note_watched_writes(session: Session, _context: Any) -> None:
    """Ask for a re-evaluation, after the commit, when a flush wrote a
    watched row (see the module text)."""
    reached: set[uuid.UUID] = set()
    everything = False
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
        column = watch.project_column
        project_id = getattr(obj, column, None) if column is not None else None
        causes.add(f"{table}_write")
        if project_id is None:
            everything = True
        else:
            reached.add(project_id)
    if not causes or not gate_verdicts_enabled():
        return
    _remember(session, None if everything else reached, ",".join(sorted(causes)))


__all__ = [
    "REEVALUATE_TASK",
    "WATCHED_TABLES",
    "Watch",
    "request_reevaluation",
    "request_reevaluation_after_commit",
]
