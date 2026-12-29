# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.operator_alert_check``: every five minutes, default queue.

Reads what is watched (``services.operator_alert_readings``), decides
(``services.operator_alert_rules``) and sends. There is no switch: without a
channel configured only the inbox is left, which is always there.

One run at a time holds a session-level advisory lock, on a connection of its
own, from before the reads until the last ``sent_at`` is committed. The states
and the notices are committed together before anything is sent.

Each message has a task id derived from its notice and its receiver, so a
notice that was only partly queued is queued again under the same ids and the
delivery ledger skips what was delivered. The ledger marks Slack, Teams and
email after the send. A message queued a second time while the first copy is
still being sent can therefore reach those channels twice; the inbox and the
ticket are claimed before the write and cannot, unless Redis refuses the claim.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Final, cast

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import Connection, create_engine, delete, event, func, select, text
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from core.config import database_url_sync
from core.db import _set_server_keepalives
from core.db_errors import ENGINE_OPTIONS
from models import User
from models.operator_alert import ALERT_GROUPS, OperatorAlertNotice, OperatorAlertState
from models.sync_state import TASK_SKIPPED_LOCKED_OR_NOT_SUCCEEDED
from services.operator_alert_messages import (
    KIND,
    LINKS,
    Message,
    english,
    problem_message,
    recovery_message,
)
from services.operator_alert_readings import Checked, read_all
from services.operator_alert_rules import (
    NOTICE_MAX_AGE,
    NOTICE_RETENTION,
    UNKNOWN,
    Decision,
    Group,
    State,
    decide,
    group_of,
)
from tasks.celery_app import celery_app
from tasks.notify import NO_TICKET, send_notification_task

log = structlog.get_logger("tasks.operator_alert")

TASK_NAME: Final = "trustedoss.operator_alert_check"
#: ``pg_try_advisory_lock`` key ("OPAL").
_LOCK_KEY: Final = 0x4F50414C
_STATE_COLUMNS: Final = (
    "bad_since",
    "critical_since",
    "good_since",
    "notified_severity",
    "notified_at",
    "last_checked_at",
)


@contextmanager
def _only_run() -> Iterator[Connection | None]:
    """A connection that holds the lock, or ``None`` while another run does.

    Not from the pool: a session gives its connection back at every commit, and
    a lock left on a pooled one would stop every later run. Closing it ends
    the lock, whatever happened in between.
    """
    engine = create_engine(database_url_sync(), **ENGINE_OPTIONS, poolclass=NullPool)
    event.listen(engine, "connect", _set_server_keepalives)
    with engine.connect() as connection:
        connection.execute(
            text(
                "SELECT set_config('statement_timeout', '20s', false),"
                " set_config('lock_timeout', '10s', false)"
            )
        )
        locked = connection.scalar(select(func.pg_try_advisory_lock(_LOCK_KEY)))
        # The lock belongs to the connection, so no transaction stays open
        # while the readings are taken.
        connection.commit()
        yield connection if locked else None


def _clock(session: Session) -> datetime:
    """The database's clock, which also dates a restore."""
    return cast(datetime, session.scalar(select(func.clock_timestamp())))


# ---------------------------------------------------------------------------
# Deciding
# ---------------------------------------------------------------------------


def _state_of(row: OperatorAlertState) -> State:
    return State(**{name: getattr(row, name) for name in _STATE_COLUMNS})


def _start_over_after_restore(session: Session, restored_at: datetime) -> None:
    """The rows of a restored database tell about another day.

    Not by ``last_checked_at``: a check that could not read the restore time
    has moved that one past the restore.
    """
    session.execute(
        delete(OperatorAlertState).where(OperatorAlertState.restore_checked_at < restored_at)
    )
    session.execute(
        delete(OperatorAlertNotice).where(
            OperatorAlertNotice.created_at < restored_at, OperatorAlertNotice.sent_at.is_(None)
        )
    )


def _forget_told_before(later: OperatorAlertNotice, dropped: OperatorAlertNotice) -> None:
    """``later`` followed a notice that nobody got: what came before that one
    is what had been told."""
    told = dict(later.told_before)
    for subject, before in later.told_before.items():
        if datetime.fromisoformat(before["at"]) == dropped.created_at:
            del told[subject]
            if subject in dropped.told_before:
                told[subject] = dropped.told_before[subject]
    later.told_before = told


def _ends_nothing(session: Session, recovery: OperatorAlertNotice) -> bool:
    """Whether no problem is left in front of ``recovery`` that it could end.

    A recovery ends everything told in its group, so the notice before it is a
    problem, unless that one has just been dropped.
    """
    session.flush()
    before = session.scalar(
        select(OperatorAlertNotice.event)
        .where(
            OperatorAlertNotice.alert_group == recovery.alert_group,
            OperatorAlertNotice.created_at < recovery.created_at,
        )
        .order_by(OperatorAlertNotice.created_at.desc())
        .limit(1)
    )
    return before != "problem"


def _take_back_old_notices(session: Session, now: datetime) -> int:
    """Drop what could not be queued in time, as if it had not been decided.

    What was told before it counts again: a new problem is told anew, and after
    a lost reminder the end is still told. The end of a problem nobody heard of
    is dropped with it, however recent.

    A problem with a message on the queue has been told. It stays, whatever its
    age, until the other receivers have it too, and so does its end.
    """
    unsent = session.scalars(
        select(OperatorAlertNotice)
        .where(OperatorAlertNotice.sent_at.is_(None))
        .order_by(OperatorAlertNotice.created_at)
    ).all()
    oldest = now - NOTICE_MAX_AGE
    dropped = 0
    lost: set[str] = set()
    # In the order they were decided, so a recovery is looked at when the
    # problems before it are settled.
    for place, notice in enumerate(unsent):
        if notice.first_queued_at is not None:
            continue
        if notice.event == "recovered":
            if (
                notice.created_at < oldest or notice.alert_group in lost
            ) and _ends_nothing(session, notice):
                session.delete(notice)
                dropped += 1
            continue
        if notice.created_at >= oldest:
            continue
        for row in session.scalars(
            select(OperatorAlertState).where(
                OperatorAlertState.subject.in_(notice.subjects),
                # A later notice may have told about it since.
                OperatorAlertState.notified_at == notice.created_at,
            )
        ):
            before = notice.told_before.get(row.subject)
            row.notified_severity = before["severity"] if before else None
            row.notified_at = datetime.fromisoformat(before["at"]) if before else None
        for later in unsent[place + 1 :]:
            _forget_told_before(later, notice)
        lost.add(notice.alert_group)
        session.delete(notice)
        dropped += 1
    if dropped:
        log.warning("operator_alerts.notices_not_sent_in_time", count=dropped)
    session.flush()
    return dropped


def _notices(
    group: Group,
    decision: Decision,
    known: Mapping[str, State],
    checked: Checked,
    now: datetime,
) -> Iterator[OperatorAlertNotice]:
    def notice(message: Message, **more: Any) -> OperatorAlertNotice:
        return OperatorAlertNotice(
            id=uuid.uuid4(),
            alert_group=group,
            message_key=message.key,
            params=message.params,
            created_at=now,
            **more,
        )

    if decision.problem is not None:
        yield notice(
            problem_message(group, decision.problem, checked.readings),
            event="problem",
            severity=decision.problem.severity,
            subjects=list(decision.problem.subjects),
            told_before={
                subject: {"severity": state.notified_severity, "at": state.notified_at.isoformat()}
                for subject, state in known.items()
                if subject in decision.problem.subjects and state.notified_at is not None
            },
            # A problem that goes on has its ticket already.
            opens_ticket=decision.problem.is_new,
        )
    if decision.recovered:
        yield notice(
            recovery_message(group),
            event="recovered",
            severity=None,
            subjects=[],
            opens_ticket=False,
        )


def record(session: Session, checked: Checked, now: datetime) -> dict[str, int]:
    """Store the new states and the notices they call for. Does not commit."""
    if checked.restored_at is not None:
        _start_over_after_restore(session, checked.restored_at)
    dropped = _take_back_old_notices(session, now)

    rows = {row.subject: row for row in session.scalars(select(OperatorAlertState))}
    readings = dict(checked.readings)
    for subject in list(rows):
        if subject in readings:
            continue
        if group_of(subject) in checked.unread:
            readings[subject] = UNKNOWN
        else:
            # Switched off, or no longer scheduled: nothing to watch or to end.
            session.delete(rows.pop(subject))

    decided = 0
    for group in cast("tuple[Group, ...]", ALERT_GROUPS):
        here = {s: r for s, r in readings.items() if group_of(s) == group}
        known = {s: _state_of(rows[s]) for s in here if s in rows}
        decision = decide(group, known, here, now)
        for subject, state in decision.states.items():
            target = rows.get(subject)
            if target is None:
                target = OperatorAlertState(subject=subject, restore_checked_at=now)
                session.add(target)
            elif checked.restore_known:
                target.restore_checked_at = now
            for name in _STATE_COLUMNS:
                setattr(target, name, getattr(state, name))
        for notice in _notices(group, decision, known, checked, now):
            session.add(notice)
            decided += 1
    session.execute(
        delete(OperatorAlertNotice).where(
            OperatorAlertNotice.created_at < now - NOTICE_RETENTION
        )
    )
    return {"watched": len(readings), "notices": decided, "notices_dropped": dropped}


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------


def _super_admins(session: Session) -> list[tuple[uuid.UUID, str]]:
    rows = session.execute(
        select(User.id, User.email)
        .where(
            User.is_superuser.is_(True),
            User.is_active.is_(True),
            User.is_service_account.is_(False),
            # What anonymising leaves in place of the address.
            User.email.not_like("anonymised-%@invalid"),
        )
        .order_by(User.id)
    )
    return [(user_id, email) for user_id, email in rows]


def message_id(notice_id: uuid.UUID, receiver: str) -> str:
    """The same for the same notice and receiver, however often it is queued."""
    return str(uuid.uuid5(notice_id, receiver))


def _messages(
    notice: OperatorAlertNotice, admins: list[tuple[uuid.UUID, str]]
) -> Iterator[dict[str, Any]]:
    title, body = english(notice.message_key, notice.params)
    link = LINKS[notice.alert_group]
    context: dict[str, Any] = {
        "alert": notice.alert_group,
        "state": notice.event,
        "severity": notice.severity,
        "title": title,
        "body": body,
        "link": link,
    }
    silent = {**context, NO_TICKET: True}
    yield {
        "args": (KIND, context if notice.opens_ticket else silent, ["slack", "teams"], []),
        "task_id": message_id(notice.id, "channels"),
    }
    for user_id, address in admins:
        yield {
            "args": (KIND, silent, ["email"], [address]),
            "kwargs": {
                "user_id": str(user_id),
                "in_app_title": title,
                "in_app_body": body,
                "in_app_link": link,
                "in_app_message_key": notice.message_key,
                "in_app_params": notice.params,
            },
            "task_id": message_id(notice.id, f"user:{user_id}"),
        }


def _queue(
    session: Session, notice: OperatorAlertNotice, admins: list[tuple[uuid.UUID, str]]
) -> bool:
    """Whether the broker took every message of ``notice``."""
    for message in _messages(notice, admins):
        try:
            send_notification_task.apply_async(**message)
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 - the next run queues the same messages
            log.warning("operator_alerts.queue_failed", error_type=type(exc).__name__)
            return False
        if notice.first_queued_at is None:
            # At once: from here on somebody hears of it, whatever becomes of
            # the other messages or of this run.
            notice.first_queued_at = _clock(session)
            session.commit()
    return True


def send_pending(session: Session) -> dict[str, int]:
    """Queue every notice that is not queued yet, oldest first."""
    pending = session.scalars(
        select(OperatorAlertNotice)
        .where(OperatorAlertNotice.sent_at.is_(None))
        .order_by(OperatorAlertNotice.created_at, OperatorAlertNotice.id)
    ).all()
    admins = _super_admins(session) if pending else []
    session.commit()
    sent = 0
    for notice in pending:
        if not _queue(session, notice, admins):
            # The broker refuses the rest as well.
            break
        notice.sent_at = _clock(session)
        session.commit()
        sent += 1
    return {"sent": sent, "unsent": len(pending) - sent}


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def operator_alert_check_task() -> dict[str, Any]:
    with _only_run() as connection:
        if connection is None:
            log.info("operator_alerts.already_running")
            return {"skipped_reason": TASK_SKIPPED_LOCKED_OR_NOT_SUCCEEDED}
        with Session(bind=connection, expire_on_commit=False) as session:
            now = _clock(session)
            session.commit()
            checked = asyncio.run(read_all(now))
            summary: dict[str, Any] = record(session, checked, now)
            session.commit()
            summary |= send_pending(session)
    log.info("operator_alerts.done", **summary)
    return summary


__all__ = [
    "TASK_NAME",
    "message_id",
    "operator_alert_check_task",
    "record",
    "send_pending",
]
