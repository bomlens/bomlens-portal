# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The command erases what ``services.user_data_inventory`` says it erases.

The inventory is a list, and a list can be edited without touching the code it
describes. So these tests take it as the expectation: they store a value in
every column it marks as erased, run the command, and read each one back. An
entry nobody stored a value for fails too, because a column that was empty all
along proves nothing about the command.

The second half covers accounts anonymised before a column joined the list.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import make_url, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import scripts.anonymise_user as command
from models import Membership, Organization, Team, User
from scripts.anonymise_user import anonymise, clean_already_anonymised
from services.user_anonymisation_service import approve, open_request
from services.user_data_inventory import INVENTORY, ROW, Handling
from tests._db_required import migrate_to_head, require_database_url
from tests._helpers import make_project, make_user

pytestmark = pytest.mark.integration

BACKEND = Path(__file__).resolve().parents[2]

#: Rows of a table that belong to one person. Everything else is ``user_id``.
_OWNED_BY = {
    "users": "id = :subject",
    "audit_logs": "actor_user_id = :subject",
    "groups": "id = :team",
}

ERASED = sorted(
    (table, column, entry)
    for table, columns in INVENTORY.items()
    for column, entry in columns.items()
    if entry.handling is not Handling.RETAINED
)


@dataclass(frozen=True)
class Person:
    id: uuid.UUID
    team_id: uuid.UUID
    email: str


Factory = async_sessionmaker[AsyncSession]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def factory() -> AsyncIterator[Factory]:
    """Sessions with the audit listeners, as the application's are: the command
    refuses a request the audit log has never heard of."""
    from core.audit import install_audit_listeners

    engine = create_async_engine(require_database_url(), future=True)
    made = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    install_audit_listeners(made)
    yield made
    await engine.dispose()


@pytest.fixture
async def session(factory: Factory) -> AsyncIterator[AsyncSession]:
    async with factory() as s:
        yield s


_PERSONAL_ORG: list[uuid.UUID] = []


async def _personal_org(session: AsyncSession) -> uuid.UUID:
    if not _PERSONAL_ORG:
        suffix = uuid.uuid4().hex[:8]
        org = Organization(name=f"Personal org {suffix}", slug=f"org-{suffix}", is_personal=True)
        session.add(org)
        await session.commit()
        _PERSONAL_ORG.append(org.id)
    return _PERSONAL_ORG[0]


async def _store_later_additions(session: AsyncSession, person_id: uuid.UUID) -> None:
    """What the command did not erase before: also the state an account
    anonymised by an earlier version was left in."""
    team_id = (
        await session.execute(
            text("SELECT group_id FROM memberships WHERE user_id = :u"), {"u": person_id}
        )
    ).scalar_one()
    team = await session.get(Team, team_id)
    assert team is not None
    project = await make_project(session, team=team)
    values = {"u": person_id, "p": project.id, "t": team_id}
    for statement in (
        "INSERT INTO report_downloads "
        "(project_id, team_id, user_id, report_type, format, client_ip, user_agent) "
        "VALUES (:p, :t, :u, 'sbom', 'spdx-json', '198.51.100.7', 'Mozilla/5.0')",
        "INSERT INTO user_recovery_codes (user_id, code_hash) VALUES (:u, 'unused')",
        "INSERT INTO user_recovery_codes (user_id, code_hash, used_at) VALUES (:u, 'used', now())",
        "INSERT INTO notifications (user_id, kind, title, body) "
        "VALUES (:u, 'commit_status_forged', 'Commit status overwritten', 'kim-example wrote it')",
        "UPDATE users SET mfa_enabled = true, mfa_secret_encrypted = 'ciphertext', "
        "mfa_last_counter = 42 WHERE id = :u",
    ):
        await session.execute(text(statement), values)
    await session.commit()


async def _person(session: AsyncSession) -> Person:
    """Somebody with a value in every column the inventory says is erased."""
    user = await make_user(session, full_name="Kim Example")
    team = Team(
        organization_id=await _personal_org(session),
        name=f"{user.email}'s Team",
        slug=f"t-{uuid.uuid4().hex[:8]}",
        description=f"Personal team for {user.email}",
    )
    session.add(team)
    await session.flush()
    session.add(Membership(user_id=user.id, team_id=team.id, role="group_admin"))
    await session.flush()
    values = {"u": user.id, "x": uuid.uuid4().hex, "e": user.email}
    for statement in (
        "INSERT INTO refresh_tokens (user_id, jti, token_hash, expires_at) "
        "VALUES (:u, :x, 'hash', now() + interval '1 day')",
        "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) "
        "VALUES (:u, :x, now() + interval '1 hour')",
        "INSERT INTO oauth_identities (user_id, provider, provider_user_id, email) "
        "VALUES (:u, 'github', :x, :e)",
        "INSERT INTO saved_searches (user_id, name, kind, params) "
        "VALUES (:u, 'mine', 'components', '{}')",
        "INSERT INTO audit_logs (actor_user_id, action, target_table, ip, user_agent) "
        "VALUES (:u, 'update', 'projects', '198.51.100.7', 'Mozilla/5.0')",
        "INSERT INTO sign_in_failure_counts (bucket_start, kind, user_id, wrong_password_count) "
        "VALUES ('2026-03-04T10:00Z', 'user', :u, 2)",
    ):
        await session.execute(text(statement), values)
    await session.commit()
    await _store_later_additions(session, user.id)
    return Person(user.id, team.id, user.email)


async def _read(session: AsyncSession, person: Person) -> dict[tuple[str, str], list[Any]]:
    """Every erased column of this person's rows; for whole rows, their ids."""
    found: dict[tuple[str, str], list[Any]] = {}
    for table, column, _entry in ERASED:
        selected = "id" if column == ROW else column
        where = _OWNED_BY.get(table, "user_id = :subject")
        rows = await session.execute(
            text(f"SELECT {selected}::text FROM {table} WHERE {where} ORDER BY id"),  # noqa: S608
            {"subject": person.id, "team": person.team_id}
            if ":team" in where
            else {"subject": person.id},
        )
        found[(table, column)] = list(rows.scalars())
    return found


async def _approve_for(session: AsyncSession, subject_id: uuid.UUID) -> uuid.UUID:
    requester = await make_user(session, is_superuser=True)
    approver = await make_user(session, is_superuser=True)
    row = await open_request(session, subject_user_id=subject_id, requested_by_user_id=requester.id)
    await approve(session, request_id=row.id, approved_by_user_id=approver.id)
    return row.id


async def _anonymised_earlier(session: AsyncSession) -> Person:
    """An account anonymised by a version that did not know the later additions."""
    person = await _person(session)
    await _approve_for(session, person.id)
    await anonymise(session, subject_id=person.id)
    await _store_later_additions(session, person.id)
    return person


def _nullable(table: str, column: str) -> bool:
    return bool(User.metadata.tables[table].columns[column].nullable)


def _still_there(
    before: dict[tuple[str, str], list[Any]],
    after: dict[tuple[str, str], list[Any]],
    *,
    repeatable_only: bool,
) -> list[str]:
    left = []
    for table, column, entry in ERASED:
        if repeatable_only and not entry.repeatable:
            continue
        old, new = before[(table, column)], after[(table, column)]
        assert any(value is not None for value in old), (
            f"{table}.{column} is marked as erased but this test stored nothing in it; "
            "store a value in _person or _store_later_additions"
        )
        if column == ROW:
            erased = not new
        elif _nullable(table, column) and (table, column) != ("groups", "name"):
            erased = len(new) == len(old) and all(value is None for value in new)
        else:
            erased = len(new) == len(old) and not set(old) & set(new)
        if not erased:
            left.append(f"{table}.{column}")
    return left


async def test_everything_the_inventory_marks_as_erased_is_erased(
    session: AsyncSession,
) -> None:
    subject, bystander = await _person(session), await _person(session)
    await _approve_for(session, subject.id)
    before, untouched = await _read(session, subject), await _read(session, bystander)

    await anonymise(session, subject_id=subject.id)

    left = _still_there(before, await _read(session, subject), repeatable_only=False)
    assert not left, f"the inventory says these are erased and the command left them: {left}"
    assert await _read(session, bystander) == untouched, "somebody else's records changed"


async def test_the_download_history_keeps_who_and_what(session: AsyncSession) -> None:
    person = await _person(session)
    await _approve_for(session, person.id)

    counts = await anonymise(session, subject_id=person.id)

    rows = (
        await session.execute(
            text(
                "SELECT user_id, report_type::text, format, client_ip, user_agent "
                "FROM report_downloads WHERE user_id = :u"
            ),
            {"u": person.id},
        )
    ).all()
    assert [tuple(r) for r in rows] == [(person.id, "sbom", "spdx-json", None, None)]
    assert counts["report_downloads_cleared"] == 1


async def test_a_run_that_fails_late_clears_nothing(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The new steps are inside the command's one transaction."""
    person = await _person(session)
    await _approve_for(session, person.id)
    before = await _read(session, person)

    async def _fail(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("stopped")

    monkeypatch.setattr(command, "mark_executed", _fail)
    with pytest.raises(RuntimeError, match="stopped"):
        await anonymise(session, subject_id=person.id)
    await session.rollback()

    assert await _read(session, person) == before


# ---------------------------------------------------------------------------
# Accounts anonymised by an earlier version
# ---------------------------------------------------------------------------


async def _erasure_rows(session: AsyncSession, subject_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = await session.execute(
        text(
            "SELECT diff FROM audit_logs WHERE action = 'anonymise' "
            "AND target_table = 'users' AND target_id = :t ORDER BY created_at"
        ),
        {"t": str(subject_id)},
    )
    return list(rows.scalars())


async def test_an_earlier_erasure_is_completed_once(
    factory: Factory, session: AsyncSession
) -> None:
    person = await _anonymised_earlier(session)
    # A value the first run had set and somebody changed since. The later run
    # must not repeat that part of the work.
    await session.execute(
        text("UPDATE groups SET name = 'Named again' WHERE id = :t"), {"t": person.team_id}
    )
    await session.commit()
    account = text("SELECT email, hashed_password, password_changed_at FROM users WHERE id = :u")
    account_before = (await session.execute(account, {"u": person.id})).one()
    before = await _read(session, person)
    await session.rollback()

    result = await clean_already_anonymised(factory)

    after = await _read(session, person)
    left = _still_there(before, after, repeatable_only=True)
    assert not left, f"a repeated run left these behind: {left}"
    once_only = {(t, c) for t, c, entry in ERASED if not entry.repeatable}
    assert {k: after[k] for k in once_only} == {k: before[k] for k in once_only}
    assert (await session.execute(account, {"u": person.id})).one() == account_before

    counts = result.cleaned[person.id]
    assert counts == {
        "mfa_cleared": 1,
        "notifications": 1,
        "report_downloads_cleared": 1,
        "user_recovery_codes": 2,
    }
    recorded = await _erasure_rows(session, person.id)
    assert len(recorded) == 2
    assert recorded[1]["counts"] == counts
    assert recorded[1]["already_anonymised"] is True
    assert "198.51.100.7" not in json.dumps(recorded) and "Mozilla" not in json.dumps(recorded)
    await session.rollback()

    again = await clean_already_anonymised(factory)

    assert person.id not in again.cleaned and person.id not in again.skipped
    assert again.unchanged >= 1
    assert (
        len(await _erasure_rows(session, person.id)) == 2
    ), "a run that erased nothing wrote an audit row"


async def test_accounts_that_do_not_qualify_are_skipped_and_the_rest_are_cleaned(
    factory: Factory, session: AsyncSession
) -> None:
    """An ``executed`` row alone is not authority: the application can write one."""
    good = await _anonymised_earlier(session)

    named_again = await _anonymised_earlier(session)
    await session.execute(
        text("UPDATE users SET email = :e WHERE id = :u"),
        {"e": f"back-{uuid.uuid4().hex}@example.com", "u": named_again.id},
    )
    active = await _anonymised_earlier(session)
    await session.execute(text("UPDATE users SET is_active = true WHERE id = :u"), {"u": active.id})

    # Somebody nobody asked to erase, and an ``executed`` row written by SQL.
    victim = await _person(session)
    # The same row for an account that does look anonymised: only the missing
    # audit record of the request gives it away.
    forged = await _person(session)
    await session.execute(
        text("UPDATE users SET email = :e, is_active = false WHERE id = :u"),
        {"e": f"anonymised-{forged.id.hex}@invalid", "u": forged.id},
    )
    requester = await make_user(session, is_superuser=True)
    approver = await make_user(session, is_superuser=True)
    for target in (victim, forged):
        await session.execute(
            text(
                "INSERT INTO user_anonymisation_requests (subject_user_id, "
                "requested_by_user_id, approved_by_user_id, state, expires_at, "
                "approved_at, executed_at) "
                "VALUES (:s, :r, :a, 'executed', now(), now(), now())"
            ),
            {"s": target.id, "r": requester.id, "a": approver.id},
        )
    await session.commit()
    refused = (named_again, active, victim, forged)
    before = {p.id: await _read(session, p) for p in refused}
    good_before = await _read(session, good)
    await session.rollback()

    result = await clean_already_anonymised(factory)

    assert result.skipped[named_again.id] == command.NOT_ANONYMISED
    assert result.skipped[active.id] == command.NOT_ANONYMISED
    assert result.skipped[victim.id] == command.NOT_ANONYMISED
    assert result.skipped[forged.id] == command.NOT_CORROBORATED
    for person in refused:
        assert await _read(session, person) == before[person.id], "a skipped account changed"
    assert not _still_there(good_before, await _read(session, good), repeatable_only=True)


async def test_a_database_error_on_one_account_does_not_stop_the_others(
    factory: Factory, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken, good = await _anonymised_earlier(session), await _anonymised_earlier(session)
    before = await _read(session, broken)
    await session.rollback()
    real = command._record_erasure

    async def _record(session: AsyncSession, **kwargs: Any) -> None:
        if kwargs["subject_id"] == broken.id:
            raise OperationalError("INSERT", {}, Exception("connection lost"))
        await real(session, **kwargs)

    monkeypatch.setattr(command, "_record_erasure", _record)
    result = await clean_already_anonymised(factory)

    assert result.failed == {broken.id: "OperationalError"}
    assert good.id in result.cleaned
    assert await _read(session, broken) == before, "half of a failed account was kept"


async def test_a_new_approval_for_an_anonymised_account_clears_it_too(
    session: AsyncSession,
) -> None:
    person = await _anonymised_earlier(session)
    before = await _read(session, person)
    await _approve_for(session, person.id)

    await anonymise(session, subject_id=person.id)

    left = _still_there(before, await _read(session, person), repeatable_only=True)
    assert not left, left


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------


def _run(**env: str) -> subprocess.CompletedProcess[str]:
    """The command as an operator starts it, with only the variables given."""
    inherited = {
        k: v
        for k, v in os.environ.items()
        if k not in {"SUBJECT_USER_ID", "CONFIRM", "CLEAN_ALREADY_ANONYMISED", "DATABASE_URL_OWNER"}
    }
    return subprocess.run(
        [sys.executable, "-m", "scripts.anonymise_user"],
        cwd=BACKEND,
        env={**inherited, **env},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


async def test_the_command_cleans_every_earlier_erasure(session: AsyncSession) -> None:
    person = await _anonymised_earlier(session)
    before = await _read(session, person)
    await session.rollback()

    unconfirmed = _run(CLEAN_ALREADY_ANONYMISED="yes")
    assert unconfirmed.returncode == 2 and "CONFIRM=yes" in unconfirmed.stderr
    both = _run(CLEAN_ALREADY_ANONYMISED="yes", CONFIRM="yes", SUBJECT_USER_ID=str(person.id))
    assert both.returncode == 2 and "SUBJECT_USER_ID" in both.stderr
    assert await _read(session, person) == before
    await session.rollback()

    done = _run(CLEAN_ALREADY_ANONYMISED="yes", CONFIRM="yes")

    assert done.returncode == 0, done.stderr
    assert "report_downloads_cleared: " in done.stdout
    assert "198.51.100.7" not in done.stdout + done.stderr
    assert not _still_there(before, await _read(session, person), repeatable_only=True)


@pytest.mark.parametrize("quote", ['"', "'"])
async def test_the_command_reads_a_url_in_quotes(session: AsyncSession, quote: str) -> None:
    """The guide copies the value out of ``.env``, where quotes are allowed."""
    person = await _anonymised_earlier(session)
    before = await _read(session, person)
    await session.rollback()

    done = _run(
        DATABASE_URL_OWNER=f"{quote}{require_database_url()}{quote}",
        CLEAN_ALREADY_ANONYMISED="yes",
        CONFIRM="yes",
    )

    assert done.returncode == 0, done.stderr
    assert not _still_there(before, await _read(session, person), repeatable_only=True)


async def test_the_application_role_is_refused(session: AsyncSession) -> None:
    """Told before anything runs, rather than as a permission error per account."""
    person = await _anonymised_earlier(session)
    before = await _read(session, person)
    role, password = f"trustedoss_app_test_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
    await session.execute(text(f"CREATE ROLE {role} WITH LOGIN PASSWORD '{password}'"))
    await session.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))
    await session.execute(
        text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}")
    )
    await session.commit()
    try:
        url = make_url(require_database_url()).set(username=role, password=password)
        refused = _run(
            DATABASE_URL_OWNER=url.render_as_string(hide_password=False),
            CLEAN_ALREADY_ANONYMISED="yes",
            CONFIRM="yes",
        )
        assert refused.returncode == 2, refused.stdout
        assert "DATABASE_URL_OWNER" in refused.stderr
        assert await _read(session, person) == before
        await session.rollback()
    finally:
        await session.execute(text(f"DROP OWNED BY {role}"))
        await session.execute(text(f"DROP ROLE {role}"))
        await session.commit()


async def _main(monkeypatch: pytest.MonkeyPatch, **env: str) -> int:
    """The same entry point in this process, where its steps can be replaced."""
    for name in ("SUBJECT_USER_ID", "CONFIRM", "CLEAN_ALREADY_ANONYMISED"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DATABASE_URL_OWNER", require_database_url())
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return await command._main()


def _summary(printed: list[str]) -> str:
    """The first line of the report; log lines share standard output."""
    return next(line for line in printed if line.startswith("already anonymised accounts: "))


async def test_the_command_reports_each_outcome_and_fails_if_one_account_did(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    broken, good = await _anonymised_earlier(session), await _anonymised_earlier(session)
    active = await _anonymised_earlier(session)
    await session.execute(text("UPDATE users SET is_active = true WHERE id = :u"), {"u": active.id})
    await session.commit()
    good_before = await _read(session, good)
    await session.rollback()
    real = command._record_erasure

    async def _record(session: AsyncSession, **kwargs: Any) -> None:
        if kwargs["subject_id"] == broken.id:
            raise OperationalError("INSERT", {}, Exception("connection lost"))
        await real(session, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr(command, "_record_erasure", _record)
        code = await _main(patched, CLEAN_ALREADY_ANONYMISED="yes", CONFIRM="yes")

    printed = capsys.readouterr().out.splitlines()
    assert code == 1
    assert f"  failed {broken.id}: OperationalError" in printed
    assert f"  skipped {active.id}: {command.NOT_ANONYMISED}" in printed
    assert _summary(printed).endswith(" 1 failed")
    assert not _still_there(good_before, await _read(session, good), repeatable_only=True)
    await session.rollback()

    # Running it again finishes the account that failed.
    assert await _main(monkeypatch, CLEAN_ALREADY_ANONYMISED="yes", CONFIRM="yes") == 0
    printed = capsys.readouterr().out.splitlines()
    assert _summary(printed).startswith("already anonymised accounts: 1 cleaned, ")
    assert "  report_downloads_cleared: 1" in printed


async def test_the_command_refuses_before_it_changes_anything(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    person = await _anonymised_earlier(session)
    before = await _read(session, person)
    await session.rollback()

    async def _not_the_owner(_session: AsyncSession) -> bool:
        return False

    clean = {"CLEAN_ALREADY_ANONYMISED": "yes"}
    for env, reason in (
        (clean, "CONFIRM=yes"),
        ({**clean, "CONFIRM": "yes", "SUBJECT_USER_ID": str(person.id)}, "unset SUBJECT_USER_ID"),
    ):
        assert await _main(monkeypatch, **env) == 2
        assert reason in capsys.readouterr().err
    with monkeypatch.context() as patched:
        patched.setattr(command, "_is_table_owner", _not_the_owner)
        assert await _main(patched, **clean, CONFIRM="yes") == 2
    assert "DATABASE_URL_OWNER" in capsys.readouterr().err

    assert await _read(session, person) == before
