# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Anonymising clears the person's audit rows that name no actor (0155).

A sign-up, a renewed or ended session, a provider sign-in and a password reset
can leave rows without an actor. ``audit_logs_scrub_pii`` finds the ones that
the log itself shows to be this person's, and must not reach any other row.

``fixtures/audit_rows_v0_31_0.json`` holds rows that v0.31.0 wrote for each of
those sequences, and ``audit_rows_v0_22_2.json`` a provider sign-up that made a
team in an organization already there. Every test stores the whole recording
under new ids, so the other people in it are bystanders, and compares every
stored row before and after, all columns.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.security import create_access_token
from models.user_anonymisation_request import ANONYMISATION_SCOPE
from scripts.anonymise_user import anonymise
from services.user_anonymisation_service import approve, cancel, open_request
from tests._db_required import migrate_to_head, require_database_url
from tests._helpers import make_user

pytestmark = pytest.mark.integration

BACKEND = Path(__file__).resolve().parents[2]
RECORDINGS = [
    BACKEND / "tests" / "fixtures" / f"audit_rows_{version}.json"
    for version in ("v0_22_2", "v0_31_0")
]
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")

#: The recorded accounts, by the sequence each one went through. The recording
#: has no live tokens: anonymising deletes them before it reads the log.
SEQUENCES = (
    "sign_up",
    "rotation",
    "sign_out",
    "expiry",
    "provider",
    "reset",
    "admin_reset",
    "changed_by_admin",
    "earlier_provider",
)

Rows = dict[str, dict[str, Any]]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """With the audit listeners: the command refuses a request without a record."""
    from core.audit import install_audit_listeners

    engine = create_async_engine(require_database_url(), future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    install_audit_listeners(factory)
    async with factory() as s:
        yield s
    await engine.dispose()


@dataclass
class Recording:
    """The recorded rows under new ids, before or after they are stored."""

    rows: list[dict[str, Any]]
    subjects: dict[str, dict[str, Any]]

    def id(self, name: str) -> uuid.UUID:
        return uuid.UUID(self.subjects[name]["id"])

    def of(self, name: str, table: str | None = None, action: str | None = None) -> list[Any]:
        """The rows of the requests this account made."""
        return [
            row
            for row in self.rows
            if row["request_id"] in self.subjects[name]["requests"]
            and table in (None, row["target_table"])
            and action in (None, row["action"])
        ]

    def add(self, **values: Any) -> dict[str, Any]:
        """One more row, from an address that is nobody's in the recording."""
        row = {
            "id": str(uuid.uuid4()),
            "created_at": "2026-12-27T08:00:00+00:00",
            "actor_user_id": None,
            "group_id": None,
            "action": "create",
            "target_id": str(uuid.uuid4()),
            "request_id": None,
            "ip": "203.0.113.99",
            "user_agent": "Somebody-Else/1.0",
            "diff": {},
            **values,
        }
        self.rows.append(row)
        return row


def _recording() -> Recording:
    fresh: dict[str, str] = {}
    raw = _UUID.sub(
        lambda found: fresh.setdefault(found[0], str(uuid.uuid4())),
        json.dumps([json.loads(path.read_text()) for path in RECORDINGS]),
    )
    data = json.loads(raw)
    return Recording(
        [row for part in data for row in part["rows"]],
        {name: subject for part in data for name, subject in part["subjects"].items()},
    )


async def _store(session: AsyncSession, recording: Recording) -> None:
    for subject in recording.subjects.values():
        await session.execute(
            text(
                "INSERT INTO users (id, email, hashed_password) VALUES (:id, :e, '!') "
                "ON CONFLICT (id) DO NOTHING"
            ),
            {"id": subject["id"], "e": f"recorded-{subject['id']}@example.com"},
        )
    await session.execute(
        text(
            "INSERT INTO audit_logs (id, created_at, actor_user_id, group_id, action, "
            " target_table, target_id, request_id, ip, user_agent, diff) "
            "SELECT id, created_at, actor_user_id, group_id, action, target_table, "
            " target_id, request_id, ip, user_agent, diff "
            "FROM jsonb_populate_recordset(NULL::audit_logs, CAST(:rows AS jsonb))"
        ),
        {"rows": json.dumps(recording.rows)},
    )
    await session.commit()


async def _read(session: AsyncSession, recording: Recording) -> Rows:
    found = await session.execute(
        text("SELECT id::text, to_jsonb(a) FROM audit_logs a WHERE id = ANY(CAST(:ids AS uuid[]))"),
        {"ids": [row["id"] for row in recording.rows]},
    )
    rows = {row_id: row for row_id, row in found}
    assert len(rows) == len(recording.rows)
    return rows


async def _approve(session: AsyncSession, subject_id: uuid.UUID) -> None:
    requester = await make_user(session, is_superuser=True)
    approver = await make_user(session, is_superuser=True)
    request = await open_request(
        session, subject_user_id=subject_id, requested_by_user_id=requester.id
    )
    await approve(session, request_id=request.id, approved_by_user_id=approver.id)


async def _scrub(session: AsyncSession, subject_id: uuid.UUID) -> int:
    value = await session.execute(text("SELECT audit_logs_scrub_pii(:s)"), {"s": subject_id})
    return int(value.scalar_one())


def _cleared(before: Rows, after: Rows) -> set[str]:
    """The rows that lost their client details. Nothing else may have changed."""
    assert before.keys() == after.keys()
    changed = {row_id for row_id in before if before[row_id] != after[row_id]}
    for row_id in changed:
        assert after[row_id] == {**before[row_id], "ip": None, "user_agent": None}
    return changed


def _ids(rows: list[dict[str, Any]]) -> set[str]:
    return {row["id"] for row in rows}


async def _cleared_by_scrub(session: AsyncSession, recording: Recording, name: str) -> set[str]:
    """Store the recording, approve one account, and run the function."""
    await _store(session, recording)
    await _approve(session, recording.id(name))
    before = await _read(session, recording)
    touched = await _scrub(session, recording.id(name))
    await session.commit()
    cleared = _cleared(before, await _read(session, recording))
    assert touched == len(cleared)
    return cleared


# ---------------------------------------------------------------------------
# What is cleared
# ---------------------------------------------------------------------------


def test_the_recording_holds_rows_without_an_actor_for_every_sequence() -> None:
    recording = _recording()
    for name in SEQUENCES:
        assert any(row["actor_user_id"] is None for row in recording.of(name)), name
        assert all(row["ip"] and row["user_agent"] for row in recording.of(name)), name


@pytest.mark.parametrize("name", SEQUENCES)
async def test_the_command_clears_every_row_of_the_persons_own_requests(
    session: AsyncSession, name: str
) -> None:
    recording = _recording()
    await _store(session, recording)
    await _approve(session, recording.id(name))
    before = await _read(session, recording)

    counts = await anonymise(session, subject_id=recording.id(name))

    # Everybody else's rows, and an administrator's about this person, stay.
    cleared = _cleared(before, await _read(session, recording))
    assert cleared == _ids(recording.of(name))
    assert counts["audit_rows_scrubbed"] == len(cleared)


async def test_rows_written_under_the_earlier_table_names_are_cleared(
    session: AsyncSession,
) -> None:
    """0088 renamed ``teams`` to ``groups``; rows from before it keep the names."""
    recording = _recording()
    for row in recording.rows:
        if row["target_table"] == "groups":
            row["target_table"] = "teams"
        if row["target_table"] == "memberships" and "group_id" in row["diff"]:
            row["diff"]["team_id"] = row["diff"].pop("group_id")

    assert await _cleared_by_scrub(session, recording, "sign_up") == _ids(recording.of("sign_up"))


@pytest.mark.parametrize("table", ["refresh_tokens", "password_reset_tokens", "oauth_identities"])
async def test_an_old_create_row_without_a_target_is_cleared_by_its_owner(
    session: AsyncSession, table: str
) -> None:
    recording = _recording()
    subject, other = str(recording.id("sign_up")), str(recording.id("reset"))
    mine = recording.add(target_table=table, target_id=None, diff={"user_id": subject})
    recording.add(target_table=table, target_id=None, diff={"user_id": other})
    recording.add(
        target_table=table, target_id=None, diff={"user_id": subject}, actor_user_id=other
    )
    # A notification raised by somebody else's request is not the reader's own.
    recording.add(target_table="notifications", target_id=None, diff={"user_id": subject})

    cleared = await _cleared_by_scrub(session, recording, "sign_up")

    assert cleared == _ids(recording.of("sign_up")) | {mine["id"]}


# ---------------------------------------------------------------------------
# What is not
# ---------------------------------------------------------------------------


async def test_a_row_naming_another_actor_is_kept(session: AsyncSession) -> None:
    """An administrator ending the session, and changing the account."""
    recording = _recording()
    admin = str(recording.id("admin"))
    (token,) = recording.of("sign_out", "refresh_tokens", "create")
    recording.add(
        action="update",
        target_table="refresh_tokens",
        target_id=token["target_id"],
        actor_user_id=admin,
        diff={"revoked_at": "2026-12-27T08:00:00+00:00", "revoked_reason": "logout"},
    )
    recording.add(
        action="update",
        target_table="users",
        target_id=str(recording.id("sign_out")),
        actor_user_id=admin,
        diff={"last_login_at": None},
    )

    cleared = await _cleared_by_scrub(session, recording, "sign_out")

    assert cleared == _ids(recording.of("sign_out"))


async def test_a_change_by_an_administrator_whose_account_is_gone_is_kept(
    session: AsyncSession,
) -> None:
    """Deleting an account empties ``actor_user_id`` on its rows."""
    recording = _recording()
    subject = recording.id("changed_by_admin")
    recording.add(
        action="update",
        target_table="users",
        target_id=str(subject),
        actor_user_id=str(recording.id("admin")),
        diff={"is_superuser": True, "last_login_at": None},
    )
    for action in ("user.sessions_revoked", "user.mfa_cleared", "user.sign_in_unlocked"):
        recording.add(
            action=action,
            target_table="users",
            target_id=str(subject),
            actor_user_id=str(recording.id("admin")),
        )
    await _store(session, recording)
    await session.execute(text("DELETE FROM users WHERE id = :a"), {"a": recording.id("admin")})
    await _approve(session, subject)
    before = await _read(session, recording)
    by_admin = [row for row in before.values() if row["target_id"] == str(subject)]
    assert len(by_admin) == 6 and {row["actor_user_id"] for row in by_admin} == {None}

    await _scrub(session, subject)

    after = await _read(session, recording)
    assert _cleared(before, after) == _ids(recording.of("changed_by_admin"))


@pytest.mark.parametrize("diff", [{}, "text", ["last_login_at"], 7, None])
async def test_an_account_row_with_an_unexpected_diff_is_kept_and_stops_nothing(
    session: AsyncSession, diff: Any
) -> None:
    recording = _recording()
    subject = str(recording.id("reset"))
    await _store(session, recording)
    # Written apart: a JSON null and an SQL NULL are different values here.
    row_id = uuid.uuid4()
    await session.execute(
        text(
            "INSERT INTO audit_logs (id, action, target_table, target_id, ip, diff) "
            "VALUES (:id, 'update', 'users', :t, '203.0.113.99', CAST(:d AS jsonb))"
        ),
        {"id": row_id, "t": subject, "d": json.dumps(diff)},
    )
    await _approve(session, uuid.UUID(subject))

    assert await _scrub(session, uuid.UUID(subject)) == len(recording.of("reset"))

    kept = text("SELECT host(ip) FROM audit_logs WHERE id = :id")
    assert (await session.execute(kept, {"id": row_id})).scalar_one() == "203.0.113.99"


async def test_a_webhook_row_and_rows_of_other_tables_are_kept(session: AsyncSession) -> None:
    recording = _recording()
    subject = str(recording.id("sign_out"))
    (token,) = recording.of("sign_out", "refresh_tokens", "create")
    recording.add(target_table="scans", diff={"requested_by_user_id": None, "kind": "source"})
    notified = recording.add(target_table="notifications", diff={"user_id": subject})
    recording.add(action="update", target_table="notifications", target_id=notified["target_id"])
    # The same ids under another table say nothing about this person.
    recording.add(target_table="projects", target_id=token["target_id"])
    recording.add(target_table="projects", target_id=subject)
    unowned = recording.add(action="update", target_table="refresh_tokens")
    recording.add(
        target_table="notifications", target_id=unowned["target_id"], diff={"user_id": subject}
    )
    # Neither a sign-up, a sign-in nor a reset.
    recording.add(
        action="delete", target_table="users", target_id=subject, diff={"last_login_at": None}
    )

    cleared = await _cleared_by_scrub(session, recording, "sign_out")

    assert cleared == _ids(recording.of("sign_out"))


async def test_a_record_that_two_people_are_named_for_is_kept(session: AsyncSession) -> None:
    recording = _recording()
    disputed = {row["target_id"] for row in recording.of("rotation", "refresh_tokens", "update")}
    (target,) = disputed
    recording.add(
        target_table="refresh_tokens",
        target_id=target,
        diff={"user_id": str(recording.id("sign_up"))},
    )

    cleared = await _cleared_by_scrub(session, recording, "rotation")

    kept = {
        row["id"]
        for row in recording.of("rotation")
        if row["target_id"] == target and row["actor_user_id"] is None
    }
    assert kept
    assert cleared == _ids(recording.of("rotation")) - kept


async def test_a_guest_in_a_personal_team_does_not_reach_its_owner(
    session: AsyncSession,
) -> None:
    """Added later by an administrator whose account is gone since."""
    recording = _recording()
    (team,) = recording.of("sign_up", "groups", "create")
    recording.add(
        target_table="memberships",
        diff={"user_id": str(recording.id("reset")), "group_id": team["target_id"]},
    )

    cleared = await _cleared_by_scrub(session, recording, "reset")

    assert cleared == _ids(recording.of("reset"))


async def test_a_membership_row_cannot_point_at_somebody_elses_sign_up(
    session: AsyncSession,
) -> None:
    """It names this person, another person's team, and the moment that one was made."""
    recording = _recording()
    (team,) = recording.of("sign_up", "groups", "create")
    recording.add(
        target_table="memberships",
        created_at=team["created_at"],
        diff={"user_id": str(recording.id("reset")), "group_id": team["target_id"]},
    )

    cleared = await _cleared_by_scrub(session, recording, "reset")

    assert cleared == _ids(recording.of("reset"))


@pytest.mark.parametrize("column", ["created_at", "actor_user_id"])
@pytest.mark.parametrize("table", ["users", "memberships", "groups", "organizations"])
async def test_a_sign_up_row_from_another_moment_or_by_somebody_else(
    session: AsyncSession, table: str, column: str
) -> None:
    """The account, the team and the membership belong together or not at all.

    The organization is not needed for the other three, and is kept when it was
    not made with them. The account's own row does not depend on any of them.
    """
    recording = _recording()
    (row,) = recording.of("sign_up", table, "create")
    row[column] = (
        "2026-12-27T09:00:00+00:00" if column == "created_at" else str(recording.id("admin"))
    )

    cleared = await _cleared_by_scrub(session, recording, "sign_up")

    if table == "organizations":
        expected = _ids(recording.of("sign_up")) - {row["id"]}
    elif table == "users" and column == "actor_user_id":
        expected = set()
    else:
        expected = _ids(recording.of("sign_up", "users"))
    assert cleared == expected


async def test_without_the_accounts_own_row_the_sign_up_is_kept(session: AsyncSession) -> None:
    recording = _recording()
    (account,) = recording.of("sign_up", "users", "create")
    recording.rows.remove(account)

    # Neither of these says that the account was made then.
    same = {"target_id": account["target_id"], "created_at": account["created_at"]}
    recording.add(target_table="users", action="update", diff={"is_active": False}, **same)
    recording.add(target_table="service_accounts", **same)

    assert await _cleared_by_scrub(session, recording, "sign_up") == set()


# ---------------------------------------------------------------------------
# When it may run
# ---------------------------------------------------------------------------


async def test_an_account_anonymised_earlier_is_finished_with_a_new_request(
    session: AsyncSession,
) -> None:
    """Requested and approved over HTTP, for an account that is deactivated."""
    from main import app

    recording = _recording()
    subject = recording.id("rotation")
    quiet = Recording([], recording.subjects)
    await _store(session, quiet)
    await _approve(session, subject)
    await anonymise(session, subject_id=subject)
    # The state an earlier version left: anonymised, and these rows as they were.
    await _store(session, recording)
    before = await _read(session, recording)

    with pytest.raises(DBAPIError, match="no approved anonymisation request"):
        await _scrub(session, subject)
    await session.rollback()
    with pytest.raises(SystemExit, match="no approved anonymisation request"):
        await anonymise(session, subject_id=subject)
    await session.rollback()
    assert await _read(session, recording) == before
    await session.commit()

    async def _request_and_run() -> int:
        people = [await make_user(session, is_superuser=True) for _ in range(2)]
        headers = [
            {
                "Authorization": "Bearer "
                + create_access_token(subject=str(person.id), role="super_admin")
            }
            for person in people
        ]
        transport = ASGITransport(app=app, raise_app_exceptions=False)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            opened = await client.post(
                "/v1/user-anonymisation",
                json={"subject_user_id": str(subject)},
                headers=headers[0],
            )
            assert opened.status_code == 201, opened.text
            approved = await client.post(
                f"/v1/user-anonymisation/{opened.json()['id']}/approval", headers=headers[1]
            )
            assert approved.status_code == 200, approved.text
        counts = await anonymise(session, subject_id=subject)
        return counts["audit_rows_scrubbed"]

    assert await _request_and_run() == len(recording.of("rotation"))
    after = await _read(session, recording)
    assert _cleared(before, after) == _ids(recording.of("rotation"))
    await session.commit()

    assert await _request_and_run() == 0
    assert await _read(session, recording) == after


async def test_an_approved_request_without_an_approver_is_refused(
    session: AsyncSession,
) -> None:
    """The table accepts such a row, so the function has to look."""
    recording = _recording()
    await _store(session, recording)
    subject = recording.id("rotation")
    requester = await make_user(session, is_superuser=True)
    approver = await make_user(session, is_superuser=True)
    subject_and_approver = {"s": subject, "a": approver.id}
    await session.execute(
        text(
            "INSERT INTO user_anonymisation_requests "
            "(subject_user_id, requested_by_user_id, state, expires_at, approved_at, "
            " approved_scope) "
            "VALUES (:s, :r, 'approved', now() + interval '1 day', now(), :scope)"
        ),
        {"s": subject, "r": requester.id, "scope": ANONYMISATION_SCOPE},
    )
    await session.commit()

    with pytest.raises(DBAPIError, match="no approved anonymisation request"):
        await _scrub(session, subject)
    await session.rollback()

    # The missing approver was the reason: naming one is all it takes.
    await session.execute(
        text(
            "UPDATE user_anonymisation_requests SET approved_by_user_id = :a "
            "WHERE subject_user_id = :s"
        ),
        subject_and_approver,
    )
    assert await _scrub(session, subject) == len(recording.of("rotation"))
    await session.rollback()


async def test_the_function_and_the_service_name_the_same_scope(session: AsyncSession) -> None:
    definition = await session.scalar(
        text("SELECT pg_get_functiondef('public.audit_logs_scrub_pii(uuid)'::regprocedure)")
    )
    assert re.findall(r"\bscope CONSTANT integer := (\d+);", definition or "") == [
        str(ANONYMISATION_SCOPE)
    ]


@pytest.mark.parametrize("scope", [None, ANONYMISATION_SCOPE - 1, ANONYMISATION_SCOPE + 1])
async def test_an_approval_for_another_scope_is_refused(
    session: AsyncSession, scope: int | None
) -> None:
    recording = _recording()
    await _store(session, recording)
    subject = recording.id("rotation")
    await _approve(session, subject)
    given = text(
        "UPDATE user_anonymisation_requests SET approved_scope = :n WHERE subject_user_id = :s"
    )
    await session.execute(given, {"n": scope, "s": subject})
    await session.commit()
    before = await _read(session, recording)

    with pytest.raises(DBAPIError, match="does not cover what is cleared now") as refused:
        await _scrub(session, subject)
    assert getattr(refused.value.orig, "sqlstate", None) == "42501"
    await session.rollback()
    with pytest.raises(SystemExit, match="the approval does not cover it"):
        await anonymise(session, subject_id=subject)
    await session.rollback()
    assert await _read(session, recording) == before

    # The scope was the only reason.
    await session.execute(given, {"n": ANONYMISATION_SCOPE, "s": subject})
    assert await _scrub(session, subject) == len(recording.of("rotation"))
    await session.rollback()


async def test_no_audit_row_can_be_changed_after_the_function_in_its_transaction(
    session: AsyncSession,
) -> None:
    recording = _recording()
    await _store(session, recording)
    await _approve(session, recording.id("rotation"))
    assert await _scrub(session, recording.id("rotation")) > 0

    (other,) = recording.of("sign_out", "refresh_tokens", "update")
    with pytest.raises(DBAPIError, match="append-only"):
        await session.execute(
            text("UPDATE audit_logs SET ip = NULL, user_agent = NULL WHERE id = :id"),
            {"id": other["id"]},
        )
    await session.rollback()


async def test_a_role_that_may_write_the_tables_cannot_call_the_function(
    session: AsyncSession,
) -> None:
    subject = await make_user(session)
    await _approve(session, subject.id)
    subject_id = subject.id
    role = f"trustedoss_app_test_{uuid.uuid4().hex[:8]}"
    await session.execute(text(f"CREATE ROLE {role}"))
    await session.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))
    await session.execute(
        text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}")
    )
    await session.commit()
    try:
        await session.execute(text(f"SET LOCAL ROLE {role}"))
        with pytest.raises(DBAPIError, match="permission denied for function"):
            await _scrub(session, subject_id)
    finally:
        await session.rollback()
        await session.execute(text(f"DROP OWNED BY {role}"))
        await session.execute(text(f"DROP ROLE {role}"))
        await session.commit()


# ---------------------------------------------------------------------------
# The migration
# ---------------------------------------------------------------------------

PREVIOUS = "0154"

_DEFINITION = sa.text(
    "SELECT p.oid, pg_get_userbyid(p.proowner), p.proacl::text, p.prosecdef, p.proconfig, "
    " pg_get_function_identity_arguments(p.oid), pg_get_function_result(p.oid), "
    " has_function_privilege('public', p.oid, 'EXECUTE') "
    "FROM pg_proc p WHERE p.oid = to_regprocedure('public.audit_logs_scrub_pii(uuid)')"
)
_BODY = sa.text("SELECT prosrc FROM pg_proc WHERE proname = :name")
_LOG = sa.text("SELECT to_jsonb(a) FROM audit_logs a ORDER BY id")


@pytest.fixture
def throwaway() -> Iterator[tuple[sa.Engine, dict[str, str]]]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"scrub_mig_{uuid.uuid4().hex[:10]}"
    with admin.connect() as conn:
        conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
    target = url.set(database=name)
    env = {
        **os.environ,
        "DATABASE_URL": target.set(drivername="postgresql+asyncpg").render_as_string(
            hide_password=False
        ),
    }
    env.pop("DATABASE_URL_OWNER", None)
    env.pop("DATABASE_URL_APP", None)
    engine = sa.create_engine(target)
    try:
        yield engine, env
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def _upgrade(env: dict[str, str], to: str) -> None:
    done = subprocess.run(
        ["alembic", "upgrade", to],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    assert done.returncode == 0, done.stderr[-2000:]


def test_the_migration_replaces_the_body_and_nothing_else(
    throwaway: tuple[sa.Engine, dict[str, str]],
) -> None:
    engine, env = throwaway
    _upgrade(env, PREVIOUS)
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO audit_logs (action, target_table, target_id, ip, user_agent, diff) "
                "VALUES ('create', 'refresh_tokens', 't', '203.0.113.9', 'Browser', "
                ' \'{"user_id": "u"}\')'
            )
        )
        definition = conn.execute(_DEFINITION).one()
        body = conn.execute(_BODY, {"name": "audit_logs_scrub_pii"}).scalar_one()
        trigger = conn.execute(_BODY, {"name": "audit_logs_prevent_mutation"}).scalar_one()
        log = conn.execute(_LOG).scalars().all()

    _upgrade(env, "head")

    with engine.connect() as conn:
        after = conn.execute(_DEFINITION).one()
        assert after == definition
        assert after[3] is True and after[7] is False
        assert after[4] == ["search_path=pg_catalog, public, pg_temp"]
        assert conn.execute(_BODY, {"name": "audit_logs_scrub_pii"}).scalar_one() != body
        assert conn.execute(_BODY, {"name": "audit_logs_prevent_mutation"}).scalar_one() == trigger
        assert conn.execute(_LOG).scalars().all() == log


def test_a_new_install_gets_the_same_function(
    throwaway: tuple[sa.Engine, dict[str, str]],
) -> None:
    engine, env = throwaway
    _upgrade(env, "head")
    with engine.connect() as conn:
        definition = conn.execute(_DEFINITION).one()
        body = conn.execute(_BODY, {"name": "audit_logs_scrub_pii"}).scalar_one()
    assert definition[3] is True and definition[7] is False
    assert "signup_rows" in body


# ---------------------------------------------------------------------------
# A request that was open during the upgrade
# ---------------------------------------------------------------------------


@dataclass
class Asked:
    """One person with a request, written before 0155."""

    subject: uuid.UUID
    requester: uuid.UUID
    approver: uuid.UUID
    request: uuid.UUID


_APPROVE_WITHOUT_SCOPE = sa.text(
    "UPDATE user_anonymisation_requests SET state = 'approved', "
    "approved_by_user_id = :approver, approved_at = now() WHERE id = :request"
)
_REQUEST_AUDIT = sa.text(
    "INSERT INTO audit_logs (actor_user_id, action, target_table, target_id, ip, diff) "
    "VALUES (:actor, :action, 'user_anonymisation_requests', :request, '198.51.100.7', '{}')"
)


def _ask(conn: sa.Connection) -> Asked:
    """A person with a session and audit rows, and a pending request for them."""
    asked = Asked(*(uuid.uuid4() for _ in range(4)))
    for person in (asked.subject, asked.requester, asked.approver):
        conn.execute(
            sa.text(
                "INSERT INTO users (id, email, hashed_password, is_active, is_superuser) "
                "VALUES (:id, :email, '!', true, :admin)"
            ),
            {
                "id": person,
                "email": f"{person.hex}@example.com",
                "admin": person != asked.subject,
            },
        )
    conn.execute(
        sa.text(
            "INSERT INTO refresh_tokens (user_id, jti, token_hash, expires_at) "
            "VALUES (:s, :jti, :hash, now() + interval '1 day')"
        ),
        {"s": asked.subject, "jti": uuid.uuid4().hex, "hash": uuid.uuid4().hex},
    )
    for actor, table, diff in (
        (asked.subject, "projects", "{}"),
        (None, "refresh_tokens", json.dumps({"user_id": str(asked.subject)})),
    ):
        conn.execute(
            sa.text(
                "INSERT INTO audit_logs "
                "(actor_user_id, action, target_table, target_id, ip, user_agent, diff) "
                "VALUES (:a, 'create', :t, :id, '203.0.113.9', 'Browser', CAST(:d AS jsonb))"
            ),
            {"a": actor, "t": table, "id": str(uuid.uuid4()), "d": diff},
        )
    conn.execute(
        sa.text(
            "INSERT INTO user_anonymisation_requests "
            "(id, subject_user_id, requested_by_user_id, expires_at) "
            "VALUES (:id, :s, :r, now() + interval '7 days')"
        ),
        {"id": asked.request, "s": asked.subject, "r": asked.requester},
    )
    conn.execute(
        _REQUEST_AUDIT,
        {"actor": asked.requester, "action": "create", "request": str(asked.request)},
    )
    return asked


def _approve_without_scope(conn: sa.Connection, asked: Asked) -> None:
    """What a backend from before 0155 writes."""
    conn.execute(_APPROVE_WITHOUT_SCOPE, {"approver": asked.approver, "request": asked.request})
    conn.execute(
        _REQUEST_AUDIT,
        {"actor": asked.approver, "action": "update", "request": str(asked.request)},
    )


def _everything(engine: sa.Engine) -> dict[str, list[Any]]:
    """Every row of every table."""
    rows = 'SELECT to_jsonb(t) FROM public."{}" t ORDER BY to_jsonb(t)::text'
    with engine.connect() as conn:
        return {
            table: list(conn.execute(sa.text(rows.format(table))).scalars())
            for table in sa.inspect(conn).get_table_names(schema="public")
        }


def _command(env: dict[str, str], subject: uuid.UUID) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "scripts.anonymise_user"],
        cwd=BACKEND,
        env={**env, "SUBJECT_USER_ID": str(subject), "CONFIRM": "yes"},
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )


async def _with_service(
    env: dict[str, str], work: Callable[[AsyncSession], Awaitable[None]]
) -> None:
    from core.audit import install_audit_listeners

    engine = create_async_engine(env["DATABASE_URL"], future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    install_audit_listeners(factory)
    try:
        async with factory() as session:
            await work(session)
    finally:
        await engine.dispose()


def _assert_erased(engine: sa.Engine, asked: Asked) -> None:
    after = _everything(engine)
    (user,) = [u for u in after["users"] if u["id"] == str(asked.subject)]
    assert user["email"] == f"anonymised-{asked.subject.hex}@invalid"
    assert user["is_active"] is False
    assert after["refresh_tokens"] == []
    assert not [row for row in after["audit_logs"] if row["ip"] == "203.0.113.9"]


@pytest.mark.parametrize("approved", ["before the upgrade", "by a backend not yet replaced"])
async def test_an_approval_without_a_scope_changes_nothing_and_a_new_one_runs(
    throwaway: tuple[sa.Engine, dict[str, str]], approved: str
) -> None:
    engine, env = throwaway
    _upgrade(env, PREVIOUS)
    with engine.begin() as conn:
        asked = _ask(conn)
        if approved == "before the upgrade":
            _approve_without_scope(conn, asked)
    (request,) = _everything(engine)["user_anonymisation_requests"]
    _upgrade(env, "0155")
    upgraded = _everything(engine)
    assert upgraded["user_anonymisation_requests"] == [{**request, "approved_scope": None}]
    if approved == "by a backend not yet replaced":
        with engine.begin() as conn:
            _approve_without_scope(conn, asked)
    _upgrade(env, "head")
    before = _everything(engine)

    refused = _command(env, asked.subject)
    assert refused.returncode == 1, refused.stderr[-2000:]
    assert f"request {asked.request} was approved before an upgrade" in refused.stderr
    assert f"DELETE /v1/user-anonymisation/{asked.request}" in refused.stderr
    assert "Traceback" not in refused.stderr
    assert _everything(engine) == before

    with engine.connect() as conn, pytest.raises(DBAPIError, match="does not cover") as direct:
        conn.execute(sa.text("SELECT audit_logs_scrub_pii(:s)"), {"s": asked.subject})
    assert getattr(direct.value.orig, "pgcode", None) == "42501"
    assert _everything(engine) == before

    async def _ask_again(session: AsyncSession) -> None:
        await cancel(session, request_id=asked.request)
        again = await open_request(
            session, subject_user_id=asked.subject, requested_by_user_id=asked.requester
        )
        await approve(session, request_id=again.id, approved_by_user_id=asked.approver)

    await _with_service(env, _ask_again)
    done = _command(env, asked.subject)
    assert done.returncode == 0, done.stderr[-2000:]
    _assert_erased(engine, asked)
    states = {row["state"] for row in _everything(engine)["user_anonymisation_requests"]}
    assert states == {"cancelled", "executed"}


async def test_a_request_still_pending_at_the_upgrade_is_approved_and_runs(
    throwaway: tuple[sa.Engine, dict[str, str]],
) -> None:
    engine, env = throwaway
    _upgrade(env, PREVIOUS)
    with engine.begin() as conn:
        asked = _ask(conn)
    _upgrade(env, "head")

    async def _decide(session: AsyncSession) -> None:
        await approve(session, request_id=asked.request, approved_by_user_id=asked.approver)

    await _with_service(env, _decide)
    done = _command(env, asked.subject)

    assert done.returncode == 0, done.stderr[-2000:]
    _assert_erased(engine, asked)
