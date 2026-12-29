# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.operator_alert_check`` against PostgreSQL.

The registered task runs and commits; what it committed is read over another
connection. Time passes by moving every stored timestamp back. What a message
does is seen by running ``trustedoss.send_notification`` for each message that
was queued, up to the sends themselves.
"""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import fakeredis
import pytest
import sqlalchemy as sa

from core.config import database_url_sync
from core.security import hash_password
from models import Notification, User
from models.operator_alert import OperatorAlertNotice, OperatorAlertState
from models.task_run import TaskRun
from notifications import delivery_ledger
from notifications import dispatcher as disp
from services import admin_disk_service
from services.operator_alert_readings import Checked, disk_readings
from services.operator_alert_rules import GOOD, UNKNOWN, Reading
from tasks import notify, operator_alert, ticket_webhook
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

CRITICAL = Reading("bad", "critical", used_pct=95.0)
BAD = Reading("bad")
DISK, OTHER = "disk:workspace", "disk:trivy_db"
MINUTE = timedelta(minutes=1)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def engine() -> Iterator[sa.Engine]:
    found = sa.create_engine(database_url_sync(), isolation_level="AUTOCOMMIT")
    yield found
    found.dispose()


@pytest.fixture(autouse=True)
def _empty_tables(engine: sa.Engine) -> Iterator[None]:
    def clear() -> None:
        with engine.connect() as connection:
            connection.execute(sa.delete(OperatorAlertNotice))
            connection.execute(sa.delete(OperatorAlertState))

    clear()
    yield
    clear()


@dataclass
class Admin:
    id: uuid.UUID
    email: str


def _user(connection: sa.Connection, **columns: Any) -> Admin:
    user_id = uuid.uuid4()
    values = {
        "id": user_id,
        "email": f"operator-{user_id.hex[:12]}@example.com",
        "hashed_password": hash_password("example-password-for-tests"),
        "is_active": True,
        "is_superuser": True,
        **columns,
    }
    connection.execute(sa.insert(User).values(**values))
    return Admin(user_id, values["email"])


@pytest.fixture
def admins(engine: sa.Engine) -> Iterator[list[Admin]]:
    """Three super admins, and no other active one for the length of the test."""
    with engine.connect() as connection:
        others = list(
            connection.scalars(sa.select(User.id).where(User.is_superuser, User.is_active))
        )
        # First, because the database refuses to be left without one.
        mine = [_user(connection) for _ in range(3)]
        connection.execute(sa.update(User).where(User.id.in_(others)).values(is_active=False))
        # None of these is a super admin who can sign in.
        _user(connection, is_superuser=False)
        _user(connection, is_active=False)
        _user(connection, is_active=False, email=f"anonymised-{uuid.uuid4().hex}@invalid")
        yield sorted(mine, key=lambda a: a.id)
        connection.execute(sa.update(User).where(User.id.in_(others)).values(is_active=True))
        if others:
            ids = [a.id for a in mine]
            connection.execute(sa.update(User).where(User.id.in_(ids)).values(is_active=False))


@dataclass
class Portal:
    """The task with readings of the test's choosing, and what it queued."""

    engine: sa.Engine
    readings: dict[str, Reading] = field(default_factory=dict)
    unread: frozenset[str] = frozenset()
    restore_known: bool = True
    restored_at: datetime | None = None
    queued: list[dict[str, Any]] = field(default_factory=list)
    #: The broker takes this many messages more, then refuses.
    broker_takes: int | None = None
    while_reading: Callable[[], None] | None = None

    def queue(self, args: Any = None, kwargs: Any = None, task_id: Any = None, **_: Any) -> None:
        if self.broker_takes is not None:
            if self.broker_takes == 0:
                raise ConnectionError("broker.internal refused")
            self.broker_takes -= 1
        # What the broker would carry.
        self.queued.append(
            json.loads(json.dumps({"args": args, "kwargs": kwargs or {}, "task_id": task_id}))
        )

    async def read_all(self, _now: datetime) -> Checked:
        if self.while_reading is not None:
            self.while_reading()
        return Checked(
            dict(self.readings),
            self.unread,  # type: ignore[arg-type]
            self.restore_known,
            self.restored_at if self.restore_known else None,
        )

    def check(self) -> dict[str, Any]:
        result = operator_alert.operator_alert_check_task.apply(task_id=uuid.uuid4().hex)
        assert result.successful(), result.traceback
        found: dict[str, Any] = result.result
        return found

    def age(self, by: timedelta) -> None:
        with self.engine.connect() as connection:
            for notice in connection.execute(sa.select(OperatorAlertNotice)):
                told = {
                    subject: {
                        **before,
                        "at": (datetime.fromisoformat(before["at"]) - by).isoformat(),
                    }
                    for subject, before in notice.told_before.items()
                }
                connection.execute(
                    sa.update(OperatorAlertNotice)
                    .where(OperatorAlertNotice.id == notice.id)
                    .values(told_before=told)
                )
            for model, names in (
                (
                    OperatorAlertState,
                    (
                        "bad_since",
                        "critical_since",
                        "good_since",
                        "notified_at",
                        "last_checked_at",
                        "restore_checked_at",
                    ),
                ),
                (OperatorAlertNotice, ("created_at", "first_queued_at", "sent_at")),
            ):
                connection.execute(
                    sa.update(model).values({n: getattr(model, n) - by for n in names})
                )

    def watch(self, minutes: int, **readings: Reading) -> None:
        """Checks every five minutes for ``minutes``, the last one at the end."""
        if readings:
            self.readings = {name.replace("__", ":"): r for name, r in readings.items()}
        self.check()
        for _ in range(minutes // 5):
            self.age(5 * MINUTE)
            self.check()

    def notices(self) -> list[tuple[str, str, bool]]:
        with self.engine.connect() as connection:
            rows = connection.execute(
                sa.select(OperatorAlertNotice).order_by(OperatorAlertNotice.created_at)
            )
            return [(r.alert_group, r.event, r.sent_at is not None) for r in rows]

    def state(self, subject: str) -> Any:
        with self.engine.connect() as connection:
            return connection.execute(
                sa.select(OperatorAlertState).where(OperatorAlertState.subject == subject)
            ).one_or_none()


@pytest.fixture
def portal(engine: sa.Engine, monkeypatch: pytest.MonkeyPatch) -> Portal:
    found = Portal(engine)
    monkeypatch.setattr(operator_alert, "read_all", found.read_all)
    monkeypatch.setattr(notify.send_notification_task, "apply_async", found.queue)
    return found


@dataclass
class World:
    emails: list[tuple[str, str]] = field(default_factory=list)
    slack: list[str] = field(default_factory=list)
    teams: list[str] = field(default_factory=list)
    tickets: list[dict[str, Any]] = field(default_factory=list)

    def deliver(self, messages: list[dict[str, Any]]) -> None:
        for message in messages:
            result = notify.send_notification_task.apply(
                args=message["args"], kwargs=message["kwargs"], task_id=message["task_id"]
            )
            assert result.successful(), result.traceback


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    """Everything outside the portal: a mail server, two chats, a tracker."""
    from celery.app import trace
    from celery.app.task import Task as BaseTask

    found = World()
    server = fakeredis.FakeServer()
    monkeypatch.setattr(
        delivery_ledger,
        "redis_client",
        lambda: fakeredis.FakeRedis(server=server, decode_responses=True),
    )

    class _Batch:
        def __init__(self, payload: dict[str, Any]) -> None:
            self.subject = payload["subject"]

        async def __aenter__(self) -> _Batch:
            return self

        async def __aexit__(self, *_exc: object) -> None: ...

        async def send_to(self, to: str) -> None:
            found.emails.append((to, self.subject))

    async def slack(*, payload: dict[str, Any]) -> None:
        found.slack.append(payload["text"])

    async def teams(*, payload: dict[str, Any]) -> None:
        found.teams.append(payload["title"])

    def ticket(*, event: str, context: dict[str, Any]) -> bool:
        found.tickets.append({"event": event, **context})
        return True

    monkeypatch.setattr(disp, "_open_email_batch", _Batch)
    monkeypatch.setattr(disp, "_send_slack_channel", slack)
    monkeypatch.setattr(disp, "_send_teams_channel", teams)
    monkeypatch.setattr(ticket_webhook, "enqueue_ticket_event", ticket)
    # The ledger is keyed by the task id, which only a worker's own stack
    # protection makes visible inside the task.
    already = getattr(BaseTask, "_stackprotected", False)
    trace._install_stack_protection()
    yield found
    if not already:
        BaseTask.__call__ = trace._patched.pop("BaseTask.__call__")
        del BaseTask._stackprotected


def _inbox(engine: sa.Engine, admins: list[Admin]) -> list[tuple[uuid.UUID, str, str]]:
    with engine.connect() as connection:
        rows = connection.execute(
            sa.select(Notification.user_id, Notification.message_key, Notification.link)
            .where(Notification.user_id.in_([a.id for a in admins]))
            .order_by(Notification.user_id)
        )
        return [tuple(row) for row in rows]


# ---------------------------------------------------------------------------
# Who gets what
# ---------------------------------------------------------------------------


def test_each_receiver_gets_a_new_problem_once(
    portal: Portal, world: World, admins: list[Admin]
) -> None:
    portal.watch(60, disk__workspace=CRITICAL)
    world.deliver(portal.queued)

    title = "BomLens Portal - Disk space is running out (Critical)"
    assert sorted(world.emails) == sorted((a.email, title) for a in admins)
    assert len(world.slack) == len(world.teams) == len(world.tickets) == 1
    assert "workspace 95.0%" in world.slack[0]
    assert _inbox(portal.engine, admins) == [
        (a.id, "operator_alert_disk_problem", "/admin/disk") for a in admins
    ]
    assert portal.notices() == [("disk", "problem", True)]


def test_the_ticket_shows_what_happened_and_not_the_mark(
    portal: Portal, world: World, admins: list[Admin]
) -> None:
    portal.watch(15, backup=BAD)
    world.deliver(portal.queued)
    assert world.tickets == [
        {
            "event": "operator_alert",
            "alert": "backup",
            "state": "problem",
            "severity": "warning",
            "title": "The automatic backup needs attention",
            "body": "The last scheduled backup failed or did not finish. "
            "Open System health in the administration menu for the reason.",
            "link": "/admin/health",
        }
    ]


def test_a_reminder_and_a_recovery_open_no_ticket(
    portal: Portal, world: World, admins: list[Admin]
) -> None:
    portal.watch(15, backup=BAD)
    portal.age(timedelta(hours=24))
    portal.check()
    portal.watch(30, backup=GOOD)
    world.deliver(portal.queued)
    assert [event for _, event, _ in portal.notices()] == ["problem", "problem", "recovered"]
    assert len(world.slack) == 3
    assert len(world.emails) == 3 * len(admins)
    assert len(world.tickets) == 1


def test_an_address_goes_to_its_own_admin_and_is_not_logged(
    portal: Portal, admins: list[Admin], capsys: pytest.CaptureFixture[str]
) -> None:
    portal.watch(15, backup=BAD)
    shared, *personal = portal.queued
    assert shared["args"][2:] == [["slack", "teams"], []]
    assert "user_id" not in shared["kwargs"]
    assert {m["kwargs"]["user_id"]: m["args"][3] for m in personal} == {
        str(a.id): [a.email] for a in admins
    }
    assert all(m["args"][2] == ["email"] for m in personal)
    output = capsys.readouterr()
    assert not [a for a in admins if a.email in output.out + output.err]


# ---------------------------------------------------------------------------
# Committed, and only then sent
# ---------------------------------------------------------------------------


def test_the_state_is_kept_between_runs_and_the_run_is_recorded(
    portal: Portal, engine: sa.Engine
) -> None:
    portal.readings = {DISK: CRITICAL, OTHER: GOOD}
    task_id = uuid.uuid4().hex
    operator_alert.operator_alert_check_task.apply(task_id=task_id)
    assert portal.state(DISK).bad_since == portal.state(DISK).last_checked_at
    assert portal.state(OTHER).good_since is not None
    with engine.connect() as connection:
        outcome = connection.scalar(
            sa.select(TaskRun.outcome).where(TaskRun.celery_task_id == task_id)
        )
    assert outcome == "succeeded"


def test_the_notice_is_committed_before_anything_is_queued(
    portal: Portal, admins: list[Admin], monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[Any] = []
    real = portal.queue

    def queue(*args: Any, **kwargs: Any) -> None:
        seen.append((portal.notices(), portal.state("backup").notified_severity))
        real(*args, **kwargs)

    monkeypatch.setattr(notify.send_notification_task, "apply_async", queue)
    portal.watch(15, backup=BAD)
    assert seen == [([("backup", "problem", False)], "warning")] * 4


def test_a_notice_queued_in_part_is_finished_without_sending_twice(
    portal: Portal, world: World, admins: list[Admin]
) -> None:
    portal.watch(10, backup=BAD)
    portal.age(5 * MINUTE)
    portal.broker_takes = 2
    assert portal.check()["unsent"] == 1
    assert portal.notices() == [("backup", "problem", False)]
    world.deliver(portal.queued)
    assert (len(world.slack), len(world.emails)) == (1, 1)

    portal.broker_takes = None
    portal.age(5 * MINUTE)
    assert portal.check()["sent"] == 1
    first, again = portal.queued[:2], portal.queued[2:]
    assert [m["task_id"] for m in again[:2]] == [m["task_id"] for m in first]
    assert len({m["task_id"] for m in again}) == 4
    world.deliver(again)
    assert len(world.slack) == len(world.teams) == len(world.tickets) == 1
    assert sorted(to for to, _ in world.emails) == sorted(a.email for a in admins)
    assert len(_inbox(portal.engine, admins)) == 3
    assert portal.notices() == [("backup", "problem", True)]


def test_a_notice_nobody_got_within_an_hour_is_replaced(
    portal: Portal, admins: list[Admin]
) -> None:
    """The run committed and died; the portal was down for two hours."""
    portal.broker_takes = 0
    portal.watch(15, backup=BAD)
    assert portal.notices() == [("backup", "problem", False)]
    portal.broker_takes = None
    portal.age(timedelta(hours=2))
    assert portal.check()["notices_dropped"] == 1
    assert portal.notices() == [("backup", "problem", True)]
    assert len(portal.queued) == 4


def _lose_a_reminder(portal: Portal) -> None:
    """Told a day ago; the reminder found no broker and is too old by now."""
    portal.watch(15, backup=BAD)
    portal.age(timedelta(hours=24))
    portal.broker_takes = 0
    portal.check()
    assert portal.notices() == [("backup", "problem", True), ("backup", "problem", False)]
    portal.age(timedelta(hours=2))
    portal.broker_takes = None


def test_the_end_is_told_after_a_reminder_nobody_got(portal: Portal) -> None:
    _lose_a_reminder(portal)
    portal.watch(30, backup=GOOD)
    assert portal.notices() == [("backup", "problem", True), ("backup", "recovered", True)]


def test_a_reminder_nobody_got_is_made_again_without_a_ticket(
    portal: Portal, engine: sa.Engine
) -> None:
    _lose_a_reminder(portal)
    assert portal.check()["notices_dropped"] == 1
    assert portal.notices() == [("backup", "problem", True)] * 2
    with engine.connect() as connection:
        tickets = connection.scalars(
            sa.select(OperatorAlertNotice.opens_ticket).order_by(OperatorAlertNotice.created_at)
        ).all()
    assert tickets == [True, False]


def test_no_end_is_told_when_the_first_notice_was_lost(portal: Portal) -> None:
    portal.broker_takes = 0
    portal.watch(15, backup=BAD)
    portal.age(timedelta(hours=2))
    portal.broker_takes = None
    portal.watch(60, backup=GOOD)
    assert portal.notices() == []


def test_no_end_is_told_when_every_notice_of_a_problem_was_lost(portal: Portal) -> None:
    """The critical notice followed a warning that nobody got either, and is
    dropped by a later check than that one."""
    portal.broker_takes = 0
    portal.watch(15, disk__workspace=Reading("bad", "warning", used_pct=85.0))
    portal.age(5 * MINUTE)
    portal.watch(15, disk__workspace=CRITICAL)
    assert portal.notices() == [("disk", "problem", False)] * 2
    dropped = []
    portal.readings = {DISK: UNKNOWN}
    for _ in range(12):
        portal.age(5 * MINUTE)
        dropped.append(portal.check()["notices_dropped"])
    assert [n for n in dropped if n] == [1, 1]
    portal.broker_takes = None
    portal.watch(60, disk__workspace=GOOD)
    assert portal.notices() == []


def _lose_a_problem_that_ended_since(portal: Portal, **bad: Reading) -> None:
    """Both notices found no broker; only the problem's is too old by now."""
    portal.broker_takes = 0
    portal.watch(15, **bad)
    portal.watch(45, **dict.fromkeys(bad, GOOD))
    assert [event for _, event, sent in portal.notices() if not sent] == ["problem", "recovered"]
    portal.age(20 * MINUTE)
    portal.broker_takes = None


def test_an_end_waiting_behind_a_lost_problem_is_not_told(portal: Portal) -> None:
    _lose_a_problem_that_ended_since(portal, backup=BAD)
    assert portal.check()["notices_dropped"] == 2
    assert portal.notices() == []
    assert portal.queued == []


def test_an_earlier_problem_that_ended_does_not_count_as_told(portal: Portal) -> None:
    portal.watch(15, backup=BAD)
    portal.watch(30, backup=GOOD)
    told = len(portal.queued)
    portal.age(5 * MINUTE)
    _lose_a_problem_that_ended_since(portal, backup=BAD)
    assert portal.check()["notices_dropped"] == 2
    assert portal.notices() == [("backup", "problem", True), ("backup", "recovered", True)]
    assert len(portal.queued) == told


def test_an_end_is_told_when_another_volume_was_told_about(portal: Portal) -> None:
    """The first volume was told and got well while the second, whose notice
    was lost, kept the group from ending."""
    portal.watch(15, disk__workspace=CRITICAL)
    portal.age(5 * MINUTE)
    portal.broker_takes = 0
    portal.watch(15, **{DISK: CRITICAL, OTHER: CRITICAL})
    portal.watch(45, **{DISK: GOOD, OTHER: GOOD})
    portal.age(20 * MINUTE)
    portal.broker_takes = None
    assert portal.check()["notices_dropped"] == 1
    assert portal.notices() == [("disk", "problem", True), ("disk", "recovered", True)]


@pytest.mark.parametrize("stopped_for", [20 * MINUTE, 90 * MINUTE])
@pytest.mark.parametrize("taken", [1, 2])
def test_the_end_of_a_problem_told_to_some_is_told(
    portal: Portal, world: World, admins: list[Admin], taken: int, stopped_for: timedelta
) -> None:
    """The broker took the first messages and stopped, and the problem ended
    before it was back, more than an hour after it was told."""
    portal.watch(10, backup=BAD)
    portal.age(5 * MINUTE)
    portal.broker_takes = taken
    portal.check()
    world.deliver(portal.queued)
    portal.watch(45, backup=GOOD)
    assert portal.notices() == [("backup", "problem", False), ("backup", "recovered", False)]
    portal.age(stopped_for)
    portal.broker_takes = None
    assert portal.check()["notices_dropped"] == 0
    assert portal.notices() == [("backup", "problem", True), ("backup", "recovered", True)]

    again = portal.queued[taken:]
    assert [m["args"][1]["state"] for m in again] == ["problem"] * 4 + ["recovered"] * 4
    world.deliver(again)
    # Whoever had the problem already gets only its end now.
    assert len(world.slack) == len(world.teams) == 2
    assert len(world.tickets) == 1
    each = [to for to, _ in world.emails]
    assert sorted(each) == sorted([a.email for a in admins] * 2)
    assert len(_inbox(portal.engine, admins)) == 6


def test_the_end_of_a_problem_everybody_heard_of_is_told_late(
    portal: Portal, admins: list[Admin]
) -> None:
    portal.watch(15, backup=BAD)
    portal.age(5 * MINUTE)
    portal.broker_takes = 0
    portal.watch(30, backup=GOOD)
    portal.age(90 * MINUTE)
    portal.broker_takes = None
    assert portal.check()["notices_dropped"] == 0
    assert portal.notices() == [("backup", "problem", True), ("backup", "recovered", True)]


def test_neither_is_told_when_nobody_heard_and_both_are_old(portal: Portal) -> None:
    portal.broker_takes = 0
    portal.watch(15, backup=BAD)
    portal.watch(30, backup=GOOD)
    portal.age(90 * MINUTE)
    portal.broker_takes = None
    assert portal.check()["notices_dropped"] == 2
    assert portal.notices() == []
    assert portal.queued == []


def test_an_end_whose_problem_is_no_longer_kept_is_dropped_when_old(
    portal: Portal, engine: sa.Engine
) -> None:
    portal.watch(15, backup=BAD)
    portal.broker_takes = 0
    portal.watch(30, backup=GOOD)
    with engine.connect() as connection:
        connection.execute(
            sa.delete(OperatorAlertNotice).where(OperatorAlertNotice.event == "problem")
        )
    portal.age(90 * MINUTE)
    portal.broker_takes = None
    assert portal.check()["notices_dropped"] == 1
    assert portal.notices() == []


def test_a_late_end_goes_before_the_problem_that_began_since(
    portal: Portal, admins: list[Admin]
) -> None:
    portal.watch(15, backup=BAD)
    portal.age(5 * MINUTE)
    told = len(portal.queued)
    portal.broker_takes = 0
    portal.watch(30, backup=GOOD)
    portal.age(75 * MINUTE)
    portal.watch(15, backup=BAD)
    portal.age(5 * MINUTE)
    portal.broker_takes = None
    assert portal.check()["notices_dropped"] == 0
    assert portal.notices() == [
        ("backup", "problem", True),
        ("backup", "recovered", True),
        ("backup", "problem", True),
    ]
    states = [m["args"][1]["state"] for m in portal.queued[told:]]
    assert states == ["recovered"] * 4 + ["problem"] * 4


def test_a_problem_told_to_some_is_not_decided_again(
    portal: Portal, admins: list[Admin]
) -> None:
    portal.watch(10, backup=BAD)
    portal.age(5 * MINUTE)
    portal.broker_takes = 1
    portal.check()
    portal.age(timedelta(hours=2))
    portal.broker_takes = None
    assert portal.check()["notices_dropped"] == 0
    assert portal.notices() == [("backup", "problem", True)]
    assert len({m["task_id"] for m in portal.queued}) == 4


def test_a_lost_problem_after_one_told_to_some_is_taken_back(portal: Portal) -> None:
    """The warning reached somebody and the critical one after it nobody, so
    the warning is what was told, and its end follows."""
    portal.watch(10, disk__workspace=Reading("bad", "warning", used_pct=85.0))
    portal.age(5 * MINUTE)
    portal.broker_takes = 1
    portal.check()
    portal.age(5 * MINUTE)
    portal.watch(15, disk__workspace=CRITICAL)
    assert portal.notices() == [("disk", "problem", False)] * 2
    portal.age(timedelta(hours=2))
    portal.readings = {DISK: UNKNOWN}
    assert portal.check()["notices_dropped"] == 1
    assert portal.state(DISK).notified_severity == "warning"
    portal.broker_takes = None
    portal.watch(30, disk__workspace=GOOD)
    assert portal.notices() == [("disk", "problem", True), ("disk", "recovered", True)]


def test_a_lost_problem_of_one_group_leaves_the_end_in_another(portal: Portal) -> None:
    portal.watch(15, backup=BAD)
    portal.age(5 * MINUTE)
    portal.broker_takes = 0
    portal.watch(15, backup=BAD, disk__workspace=CRITICAL)
    portal.watch(45, backup=GOOD, disk__workspace=GOOD)
    portal.age(20 * MINUTE)
    portal.broker_takes = None
    portal.check()
    assert portal.notices() == [("backup", "problem", True), ("backup", "recovered", True)]


def test_a_lost_critical_notice_leaves_the_warning_that_was_told(portal: Portal) -> None:
    portal.watch(15, disk__workspace=Reading("bad", "warning", used_pct=85.0))
    portal.broker_takes = 0
    portal.age(5 * MINUTE)
    portal.watch(15, disk__workspace=CRITICAL)
    portal.age(timedelta(hours=2))
    portal.broker_takes = None
    portal.watch(30, disk__workspace=GOOD)
    assert portal.notices() == [("disk", "problem", True), ("disk", "recovered", True)]


def test_a_lost_critical_notice_is_made_again_as_a_new_problem(
    portal: Portal, engine: sa.Engine
) -> None:
    portal.watch(15, disk__workspace=Reading("bad", "warning", used_pct=85.0))
    portal.broker_takes = 0
    portal.age(5 * MINUTE)
    # Until the check that drops it, an hour after it was decided.
    portal.watch(75, disk__workspace=CRITICAL)
    portal.age(5 * MINUTE)
    portal.broker_takes = None
    portal.check()
    with engine.connect() as connection:
        notices = connection.execute(
            sa.select(OperatorAlertNotice.severity, OperatorAlertNotice.opens_ticket).order_by(
                OperatorAlertNotice.created_at
            )
        ).all()
    assert [tuple(n) for n in notices] == [("warning", True), ("critical", True)]


def test_an_old_notice_does_not_take_back_a_later_one(portal: Portal, engine: sa.Engine) -> None:
    """A warning that was never queued, then the critical one that was."""
    portal.watch(15, disk__workspace=CRITICAL)
    with engine.connect() as connection:
        connection.execute(
            sa.insert(OperatorAlertNotice).values(
                id=uuid.uuid4(),
                alert_group="disk",
                event="problem",
                severity="warning",
                subjects=[DISK],
                message_key="operator_alert_disk_problem",
                params={"alert_level": "warning", "volumes": "workspace 81.0%"},
                opens_ticket=True,
                created_at=datetime.now(UTC) - timedelta(hours=3),
            )
        )
    assert portal.check()["notices_dropped"] == 1
    assert portal.notices() == [("disk", "problem", True)]


def test_notices_are_kept_for_thirty_days(portal: Portal) -> None:
    portal.watch(15, backup=BAD)
    portal.age(timedelta(days=30) - MINUTE)
    portal.readings = {"backup": UNKNOWN}
    portal.check()
    assert len(portal.notices()) == 1
    portal.age(2 * MINUTE)
    portal.check()
    assert portal.notices() == []


# ---------------------------------------------------------------------------
# One run at a time
# ---------------------------------------------------------------------------


def _lock_is_free(engine: sa.Engine) -> bool:
    with engine.connect() as connection:
        free = connection.scalar(sa.select(sa.func.pg_try_advisory_lock(operator_alert._LOCK_KEY)))
        connection.execute(sa.select(sa.func.pg_advisory_unlock_all()))
    return bool(free)


def test_two_runs_at_once_send_one_set(portal: Portal, admins: list[Admin]) -> None:
    portal.watch(10, backup=BAD)
    portal.age(5 * MINUTE)
    reading, go_on = threading.Event(), threading.Event()

    def wait() -> None:
        reading.set()
        assert go_on.wait(30)

    portal.while_reading = wait
    results: list[dict[str, Any]] = []
    first = threading.Thread(target=lambda: results.append(portal.check()))
    first.start()
    assert reading.wait(30)
    portal.while_reading = None
    second = portal.check()
    go_on.set()
    first.join(30)
    assert second == {"skipped_reason": "locked_or_not_succeeded"}
    assert results[0]["sent"] == 1
    assert len(portal.queued) == 4


def test_the_lock_is_held_until_everything_is_queued(
    portal: Portal, engine: sa.Engine, admins: list[Admin], monkeypatch: pytest.MonkeyPatch
) -> None:
    free: list[bool] = []
    monkeypatch.setattr(
        notify.send_notification_task,
        "apply_async",
        lambda *_a, **_k: free.append(_lock_is_free(engine)),
    )
    portal.watch(15, backup=BAD)
    assert free == [False] * 4
    assert _lock_is_free(engine)


def test_a_run_that_fails_leaves_the_lock_and_a_failed_record(
    portal: Portal, engine: sa.Engine
) -> None:
    def fail() -> None:
        raise ValueError("broken")

    portal.while_reading = fail
    task_id = uuid.uuid4().hex
    operator_alert.operator_alert_check_task.apply(task_id=task_id)
    assert _lock_is_free(engine)
    with engine.connect() as connection:
        outcome = connection.scalar(
            sa.select(TaskRun.outcome).where(TaskRun.celery_task_id == task_id)
        )
    assert outcome == "failed"


# ---------------------------------------------------------------------------
# What is watched changes
# ---------------------------------------------------------------------------


def test_a_group_that_cannot_be_read_keeps_what_was_known(portal: Portal) -> None:
    portal.watch(15, disk__workspace=CRITICAL, backup=BAD)
    portal.readings, portal.unread = {"backup": BAD}, frozenset({"disk"})
    portal.age(5 * MINUTE)
    portal.check()
    assert portal.state(DISK).notified_severity == "critical"
    portal.watch(30, disk__workspace=CRITICAL, backup=BAD)
    assert len(portal.notices()) == 2


def test_one_group_does_not_hold_back_another(portal: Portal) -> None:
    portal.unread = frozenset({"disk", "tasks"})
    portal.watch(15, backup=BAD, audit_export=UNKNOWN)
    assert portal.notices() == [("backup", "problem", True)]


def test_an_export_switched_off_and_on_starts_over(portal: Portal) -> None:
    portal.watch(15, audit_export=BAD)
    portal.readings = {}
    portal.age(5 * MINUTE)
    portal.check()
    assert portal.state("audit_export") is None
    portal.watch(10, audit_export=BAD)
    # Nothing about a recovery, and not told again before it lasted.
    assert portal.notices() == [("audit_export", "problem", True)]


# ---------------------------------------------------------------------------
# After a restore
# ---------------------------------------------------------------------------


def test_a_restored_database_starts_over(portal: Portal) -> None:
    """Yesterday's rows say that something was wrong, and a notice was about
    to go out."""
    portal.broker_takes = 0
    portal.watch(15, disk__workspace=CRITICAL, backup=BAD)
    assert len(portal.notices()) == 2
    portal.age(5 * MINUTE)
    portal.broker_takes = None
    portal.restored_at = datetime.now(UTC) - MINUTE
    portal.check()
    assert portal.notices() == []
    assert portal.queued == []
    assert portal.state("backup").notified_at is None
    # Only once: the rows are newer than the restore now.
    portal.restored_at -= 10 * MINUTE
    portal.watch(15)
    assert len(portal.notices()) == 2


def test_the_check_after_one_that_could_not_read_the_restore_starts_over(
    portal: Portal,
) -> None:
    portal.watch(15, disk__workspace=CRITICAL, backup=BAD)
    portal.age(timedelta(hours=3))
    portal.restored_at = datetime.now(UTC) - 7 * MINUTE
    portal.restore_known = False
    for _ in range(2):
        portal.check()
        assert portal.state("backup").notified_severity == "warning"
        portal.age(MINUTE)
    portal.restore_known = True
    portal.check()
    assert portal.state("backup").notified_at is None
    assert portal.state(DISK).notified_at is None


def test_alerts_go_on_while_the_last_restore_cannot_be_read(portal: Portal) -> None:
    portal.restore_known = False
    portal.watch(60, disk__workspace=CRITICAL)
    assert portal.notices() == [("disk", "problem", True)]


def test_a_restore_before_the_last_check_changes_nothing(portal: Portal) -> None:
    portal.watch(15, backup=BAD)
    portal.restored_at = datetime.now(UTC) - timedelta(days=2)
    portal.age(5 * MINUTE)
    portal.check()
    assert portal.state("backup").notified_severity == "warning"
    assert len(portal.notices()) == 1


# ---------------------------------------------------------------------------
# A volume that does not answer
# ---------------------------------------------------------------------------


def _check_a_mount(
    portal: Portal, monkeypatch: pytest.MonkeyPatch, answers: list[bool]
) -> None:
    """Checks five minutes apart with the real disk reads. ``False`` is a check
    during which the cache volume hangs."""
    real = admin_disk_service._probe_filesystem
    # Bounds the other volumes too, so not much shorter than this.
    monkeypatch.setattr(admin_disk_service, "_READ_SECONDS", 1.0)
    for answer in answers:
        release = threading.Event()

        def probe(
            *, name: str, path: str, hangs: bool = not answer, release: threading.Event = release
        ) -> Any:
            if hangs and name == "trivy_db":
                release.wait(30)
            return real(name=name, path="/")

        monkeypatch.setattr(admin_disk_service, "_probe_filesystem", probe)
        volumes = asyncio.run(admin_disk_service.read_volumes())
        release.set()
        for thread in threading.enumerate():
            if thread.name.startswith("bounded-read-disk"):
                thread.join(30)
        portal.readings = {OTHER: disk_readings(volumes, kubernetes=False)[OTHER]}
        portal.check()
        portal.age(5 * MINUTE)


def test_a_volume_that_does_not_answer_for_15_minutes_is_told_once(
    portal: Portal, engine: sa.Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    _check_a_mount(portal, monkeypatch, [False] * 3)
    assert portal.notices() == []
    _check_a_mount(portal, monkeypatch, [False] * 3)
    assert portal.notices() == [("disk", "problem", True)]
    with engine.connect() as connection:
        notice = connection.execute(sa.select(OperatorAlertNotice)).one()
    assert notice.message_key == "operator_alert_disk_unreadable"
    assert notice.params == {"alert_level": "critical", "unreadable": "trivy_db"}


def test_one_slow_answer_is_not_told(portal: Portal, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DISK_THRESHOLD_WARNING_PCT", "99.8")
    monkeypatch.setenv("DISK_THRESHOLD_CRITICAL_PCT", "99.9")
    _check_a_mount(portal, monkeypatch, [False, True, True, True, True, False, True])
    assert portal.notices() == []


# ---------------------------------------------------------------------------
# With the real readings
# ---------------------------------------------------------------------------


def test_the_task_runs_with_its_own_readings(
    engine: sa.Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    queued: list[Any] = []
    monkeypatch.setattr(
        notify.send_notification_task, "apply_async", lambda *_a, **k: queued.append(k)
    )
    monkeypatch.setenv("AUDIT_EXPORT_URL", "https://logs.example.com/private-destination")
    portal = Portal(engine)
    assert portal.check()["watched"] > 10
    with engine.connect() as connection:
        subjects = set(connection.scalars(sa.select(OperatorAlertState.subject)))
    assert {"backup", "audit_export", DISK, "task:kev-catalog-refresh-daily"} <= subjects
    # A first look tells nothing, whatever it finds.
    assert queued == []


def test_what_is_stored_names_no_path_destination_or_error(
    portal: Portal, engine: sa.Engine
) -> None:
    portal.watch(
        15,
        disk__workspace=Reading("bad", "critical", unreadable=True),
        disk__trivy_db=CRITICAL,
        backup=BAD,
        audit_export=BAD,
        **{f"task__entry-{n}": BAD for n in range(7)},
    )
    with engine.connect() as connection:
        rows = connection.execute(sa.select(OperatorAlertNotice)).all()
    stored = {row.alert_group: row.params for row in rows}
    assert stored == {
        "disk": {
            "alert_level": "critical",
            "volumes": "trivy_db 95.0%",
            "unreadable": "workspace",
        },
        "backup": {},
        "audit_export": {},
        "tasks": {"tasks": "entry-0, entry-1, entry-2, entry-3, entry-4 (+2)"},
    }
