# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The rules of :mod:`services.approval_core`, one at a time, without a database.

Each rule is asked both ways: the case it refuses raises the caller's own
refusal (not some other error), and the case next to it passes. The paths'
own tests (``test_finding_approvals_api.py``, ``test_transition_approvals_api.py``,
``test_user_anonymisation_api.py`` and the rest) hold what each path answers
over HTTP; ``test_approval_core_paths.py`` holds that each path calls these.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import DBAPIError

from core.security import CurrentUser
from models import TransitionApproval
from services import approval_core


class Refused(Exception):
    """The caller's refusal, so a test can tell it from any other error."""


def _refuse() -> Exception:
    return Refused("refused")


# ---------------------------------------------------------------------------
# refuse_self_decision
# ---------------------------------------------------------------------------


def test_the_requester_cannot_decide() -> None:
    me = uuid.uuid4()
    with pytest.raises(Refused):
        approval_core.refuse_self_decision(me, [me], refuse=_refuse)


def test_anyone_the_path_excludes_cannot_decide() -> None:
    """The second excluded person (an anonymisation's subject) counts as the first."""
    me, requester = uuid.uuid4(), uuid.uuid4()
    with pytest.raises(Refused):
        approval_core.refuse_self_decision(me, [requester, me], refuse=_refuse)


def test_somebody_else_may_decide() -> None:
    approval_core.refuse_self_decision(uuid.uuid4(), [uuid.uuid4(), uuid.uuid4()], refuse=_refuse)


def test_a_missing_requester_excludes_nobody() -> None:
    """A NULL requester is :func:`refuse_vanished_requester`'s to refuse, not a match."""
    approval_core.refuse_self_decision(uuid.uuid4(), [None], refuse=_refuse)


def test_the_self_check_reads_every_excluded_person_not_the_first_only() -> None:
    """A generator is consumed once: the match is found wherever it is."""
    me = uuid.uuid4()
    people = (p for p in [None, uuid.uuid4(), me])
    with pytest.raises(Refused):
        approval_core.refuse_self_decision(me, people, refuse=_refuse)


# ---------------------------------------------------------------------------
# refuse_vanished_requester
# ---------------------------------------------------------------------------


def test_a_request_without_its_requester_is_refused() -> None:
    with pytest.raises(Refused):
        approval_core.refuse_vanished_requester(None, refuse=_refuse)


def test_a_request_naming_its_requester_passes() -> None:
    approval_core.refuse_vanished_requester(uuid.uuid4(), refuse=_refuse)


# ---------------------------------------------------------------------------
# refuse_unless_pending
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("state", ["approved", "rejected", "expired", "cancelled"])
def test_a_decided_request_is_refused_with_its_state(state: str) -> None:
    seen: list[str] = []

    def refuse(current: str) -> Exception:
        seen.append(current)
        return Refused(current)

    with pytest.raises(Refused):
        approval_core.refuse_unless_pending(state, refuse=refuse)
    assert seen == [state]


def test_a_waiting_request_passes() -> None:
    approval_core.refuse_unless_pending("pending", refuse=lambda s: Refused(s))


def test_the_waiting_state_is_the_callers() -> None:
    """A path whose waiting state has another name passes it in."""
    approval_core.refuse_unless_pending("open", pending="open", refuse=lambda s: Refused(s))
    with pytest.raises(Refused):
        approval_core.refuse_unless_pending("pending", pending="open", refuse=lambda s: Refused(s))


# ---------------------------------------------------------------------------
# has_expired
# ---------------------------------------------------------------------------


def test_expiry_starts_at_the_deadline() -> None:
    now = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    assert approval_core.has_expired(now, now)
    assert approval_core.has_expired(now - timedelta(microseconds=1), now)
    assert not approval_core.has_expired(now + timedelta(microseconds=1), now)


def test_a_request_without_a_deadline_does_not_expire() -> None:
    assert not approval_core.has_expired(None, datetime.now(tz=UTC))


# ---------------------------------------------------------------------------
# lock_request
# ---------------------------------------------------------------------------


class _Result:
    def __init__(self, value: object) -> None:
        self.value = value

    def scalar_one(self) -> object:
        return self.value

    def scalar_one_or_none(self) -> object:
        return self.value


class _Session:
    def __init__(self) -> None:
        self.statements: list[Any] = []
        self.row = object()

    async def execute(self, stmt: Any) -> _Result:
        self.statements.append(stmt)
        return _Result(self.row)


async def test_the_request_is_read_for_update_and_fresh() -> None:
    session = _Session()
    request_id = uuid.uuid4()
    row = await approval_core.lock_request(session, TransitionApproval, request_id)  # type: ignore[arg-type]
    assert row is session.row
    (stmt,) = session.statements
    sql = str(stmt.compile(dialect=postgresql.dialect()))
    assert sql.rstrip().endswith("FOR UPDATE"), sql
    assert "transition_approvals.id = " in sql
    # Without it the session hands back the row it read before the lock.
    assert stmt.get_execution_options().get("populate_existing") is True


async def test_a_missing_request_is_none_only_when_asked() -> None:
    session = _Session()
    session.row = None  # type: ignore[assignment]
    assert (
        await approval_core.lock_request(
            session,  # type: ignore[arg-type]
            TransitionApproval,
            uuid.uuid4(),
            missing_ok=True,
        )
        is None
    )


async def test_a_bounded_wait_sets_the_lock_timeout_before_the_lock() -> None:
    session = _Session()
    await approval_core.lock_request(
        session,  # type: ignore[arg-type]
        TransitionApproval,
        uuid.uuid4(),
        lock_timeout_seconds=3,
    )
    first, second = session.statements
    sql = str(first.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))
    assert "set_config('lock_timeout', '3000ms', true)" in sql, sql
    assert str(second.compile(dialect=postgresql.dialect())).rstrip().endswith("FOR UPDATE")


# ---------------------------------------------------------------------------
# decider_role
# ---------------------------------------------------------------------------


def _actor(team_id: uuid.UUID, role: str) -> CurrentUser:
    return CurrentUser(
        id=uuid.uuid4(),
        email="decider@example.invalid",
        role="group_admin",
        is_superuser=False,
        team_ids=[team_id],
        team_roles={team_id: role},
    )


@pytest.mark.parametrize(
    ("role", "allowed"),
    [("group_admin", True), ("super_admin", True), ("developer", False), ("viewer", False)],
)
async def test_deciding_needs_an_administrator_of_the_group(
    monkeypatch: pytest.MonkeyPatch, role: str, allowed: bool
) -> None:
    from services import security_check_access

    group = uuid.uuid4()

    async def effective(_session: object, _actor: object, group_id: uuid.UUID) -> str:
        assert group_id == group
        return role

    monkeypatch.setattr(security_check_access, "effective_project_role", effective)
    # The principal's own map says administrator everywhere: only the role
    # read on the group may answer.
    actor = _actor(group, "group_admin")
    if allowed:
        assert await approval_core.decider_role(None, actor, group, refuse=_refuse) == role  # type: ignore[arg-type]
    else:
        with pytest.raises(Refused):
            await approval_core.decider_role(None, actor, group, refuse=_refuse)  # type: ignore[arg-type]


async def test_no_role_on_the_group_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    from services import security_check_access

    async def effective(*_args: object) -> None:
        return None

    monkeypatch.setattr(security_check_access, "effective_project_role", effective)
    group = uuid.uuid4()
    with pytest.raises(Refused):
        await approval_core.decider_role(None, _actor(group, "group_admin"), group, refuse=_refuse)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# reauthorise_if_moved
# ---------------------------------------------------------------------------


async def test_a_subject_that_stayed_is_not_checked_again() -> None:
    calls: list[str] = []

    async def recheck() -> str:
        calls.append("checked")
        return "role"

    group = uuid.uuid4()
    assert await approval_core.reauthorise_if_moved(group, group, recheck) is None
    assert calls == []


async def test_a_subject_that_moved_is_checked_again_and_its_refusal_stands() -> None:
    async def recheck() -> str:
        raise Refused("not a member of the new group")

    with pytest.raises(Refused):
        await approval_core.reauthorise_if_moved(uuid.uuid4(), uuid.uuid4(), recheck)


async def test_the_recheck_answer_is_returned() -> None:
    async def recheck() -> str:
        return "group_admin"

    assert await approval_core.reauthorise_if_moved(uuid.uuid4(), uuid.uuid4(), recheck) == (
        "group_admin"
    )


# ---------------------------------------------------------------------------
# is_lock_busy
# ---------------------------------------------------------------------------


class _Orig(Exception):
    def __init__(self, sqlstate: str) -> None:
        super().__init__(sqlstate)
        self.sqlstate = sqlstate


@pytest.mark.parametrize(("sqlstate", "busy"), [("55P03", True), ("40P01", True), ("23505", False)])
def test_lock_waits_and_deadlocks_are_busy(sqlstate: str, busy: bool) -> None:
    exc = DBAPIError("SELECT 1", None, _Orig(sqlstate))
    assert approval_core.is_lock_busy(exc) is busy


def test_every_approval_path_classifies_busy_with_the_core() -> None:
    """One set of busy SQLSTATEs: the queue and the exception paths use the
    core's classifier itself, not a copy that could drift."""
    from services import finding_approval_service, finding_exception_service

    assert finding_approval_service._is_lock_timeout is approval_core.is_lock_busy
    assert finding_exception_service._is_lock_timeout is approval_core.is_lock_busy
    assert finding_exception_service.BUSY_SQLSTATES is approval_core.BUSY_SQLSTATES


def test_the_group_admin_test_is_the_one_the_findings_service_uses() -> None:
    from services import group_role, vulnerability_service

    assert vulnerability_service._has_team_admin is group_role.is_group_admin
    assert vulnerability_service._role_in_team is group_role.role_in_group
