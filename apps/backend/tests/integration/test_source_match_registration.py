# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Registering the match service: who may, what is refused, and that a key only
ever goes with the address it was entered for."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from typing import Any

import pytest
from sqlalchemy import select, text
from structlog.testing import capture_logs

from core.audit import install_audit_listeners
from core.crypto import SecretEncryptionError, decrypt_secret
from core.db import sync_session_scope
from models.auth import AuditLog
from models.source_match_registration import SourceMatchProject, SourceMatchRegistration
from schemas.admin_ops import AuditSearchQuery
from services import source_match_access
from services import source_match_registration as service
from services.admin_audit_service import search_audit
from services.source_match_access import (
    SourceMatchBusy,
    SourceMatchConflict,
    SourceMatchError,
    SourceMatchForbidden,
    SourceMatchInvalid,
    SourceMatchStale,
)
from services.source_match_projects import project_view, set_project
from services.source_match_registration import (
    RegistrationInput,
    SourceMatchAdminNotFound,
    delete_registration,
    get_registration,
    registration_etag,
    save_registration,
)
from services.source_match_switch import lock_registration
from tests._db_required import migrate_to_head
from tests._helpers import make_project
from tests._source_match_settings import (
    URL,
    People,
    add_evidence,
    evidence_states,
    one_registration,  # noqa: F401 - a fixture
    register,
)

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]

KEY = "top-secret-key-0123456789"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _rows() -> list[SourceMatchRegistration]:
    with sync_session_scope() as session:
        rows = session.scalars(
            select(SourceMatchRegistration).order_by(SourceMatchRegistration.generation)
        ).all()
        session.expunge_all()
        return list(rows)


async def _refused(session: Any, admin: Any, data: RegistrationInput, tag: str | None) -> Any:
    before = [(r.generation, r.revision, r.deleted_at) for r in _rows()]
    with pytest.raises(SourceMatchError) as info:
        await save_registration(session, admin, data, expected=tag)
    assert [(r.generation, r.revision, r.deleted_at) for r in _rows()] == before
    return info.value


@pytest.mark.parametrize("who", ["developer", "group_admin", None, "key", "demoted"])
async def test_nobody_but_a_super_admin_learns_that_there_is_a_registration(
    db_factory: Any, who: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Whatever the state: an unsupported engine must not answer first.
    monkeypatch.setenv("SCAN_ENGINE", "inprocess")
    async with db_factory() as session:
        people = await People.make(session)
        if who in ("key", "demoted"):
            actor = await people.actor("super_admin")
            if who == "key":
                actor = replace(actor, via_api_key=True)
            else:
                actor = replace(actor, role="group_admin", is_superuser=False)
        else:
            actor = await people.actor(who)
        for call in (
            get_registration(session, actor),
            save_registration(session, actor, RegistrationInput(url="?"), expected="9.9"),
            delete_registration(session, actor, expected="9.9"),
        ):
            with pytest.raises(SourceMatchAdminNotFound):
                await call


async def test_a_super_admin_demoted_while_waiting_changes_nothing(db_factory: Any) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        # Signed in as one, and not one in the database any more.
        actor = replace(await people.actor("group_admin"), role="super_admin", is_superuser=True)
        with pytest.raises(SourceMatchAdminNotFound):
            await register(session, actor)
        with pytest.raises(SourceMatchAdminNotFound):
            await delete_registration(session, actor, expected="none")
    assert _rows() == []


async def test_the_refusals_come_in_order(db_factory: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        await register(session, admin)
        wrong = RegistrationInput(url="ftp://x")
        monkeypatch.setenv("DEMO_READ_ONLY", "true")
        monkeypatch.setenv("SCAN_ENGINE", "inprocess")
        assert isinstance(await _refused(session, admin, wrong, "0.0"), SourceMatchForbidden)
        monkeypatch.delenv("DEMO_READ_ONLY")
        conflict = await _refused(session, admin, wrong, "0.0")
        assert isinstance(conflict, SourceMatchConflict)
        assert conflict.reason == "engine_unsupported"
        monkeypatch.setenv("SCAN_ENGINE", "bomlens")
        stale = await _refused(session, admin, wrong, "0.0")
        assert isinstance(stale, SourceMatchStale) and stale.current == "1.1"
        assert isinstance(await _refused(session, admin, wrong, "1.1"), SourceMatchInvalid)


@pytest.mark.parametrize(
    ("changes", "field"),
    [
        ({"url": "http://match.example.com"}, "url"),
        ({"url": "https://user:pw@match.example.com"}, "url"),
        ({"url": "https://match.example.com/?key=1"}, "url"),
        ({"url": "https://localhost"}, "url"),
        ({"url": "https://169.254.169.254"}, "url"),
        ({"url": "https://bad.example.com"}, "url"),
        ({"agreed": False}, "agreed"),
        ({"apply_to": "some"}, "apply_to"),
        ({"api_key": ""}, "api_key"),
        ({"api_key": "two words"}, "api_key"),
        ({"api_key": "line\nbreak"}, "api_key"),
        ({"api_key": "k" * 100_000}, "api_key"),
        ({"api_key": "k" * 7}, "api_key"),
        ({"url": "https://a..example.com"}, "url"),
        ({"url": f"https://{'a' * 64}.example.com"}, "url"),
        ({"url": f"https://{'a.' * 122}example.com"}, "url"),
        ({"secret_name": "match"}, "secret_name"),
    ],
)
async def test_input_that_is_refused(
    db_factory: Any, changes: dict[str, Any], field: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        data = RegistrationInput(**{"url": URL, "agreed": True, **changes})
        refused = await _refused(session, admin, data, None)
    assert isinstance(refused, SourceMatchInvalid) and refused.field == field
    assert "k" * 100 not in str(refused)


async def test_the_longest_name_and_the_shortest_key_are_taken(db_factory: Any) -> None:
    name = f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 49}.example.com"
    assert len(name) == 253
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        row = await register(session, admin, f"https://{name}.", api_key="k" * 8)
        assert row.host == name


async def test_a_name_that_cannot_be_encoded_is_refused(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def lookup(*_args: Any, **_kwargs: Any) -> Any:
        raise UnicodeError("label empty or too long")

    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        data = RegistrationInput(url=URL, agreed=True)
        # Only the address check looks a name up in a thread of its own.
        monkeypatch.setattr(service, "screen_code_host", lookup)
        refused = await _refused(session, admin, data, None)
    assert isinstance(refused, SourceMatchInvalid) and refused.field == "url"


async def test_a_forbidden_address_is_refused_behind_a_proxy_too(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The proxy looks the name up, so only what the name says can be checked."""
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.com:3128")
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        data = RegistrationInput(url="https://169.254.169.254", agreed=True)
        refused = await _refused(session, admin, data, None)
        assert isinstance(refused, SourceMatchInvalid) and refused.field == "url"
        assert (await register(session, admin, "https://bad.example.com")).generation == 1


@pytest.mark.parametrize(
    ("name", "value"),
    [("HTTPS_PROXY", "http://127.0.0.1:3128"), ("ALL_PROXY", "http://proxy.example.com:3128")],
)
async def test_a_proxy_the_engine_does_not_get_does_not_count(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    """The engine's container goes straight to the service, so the address is
    judged as without a proxy."""
    monkeypatch.setenv(name, value)
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        data = RegistrationInput(url="https://bad.example.com", agreed=True)
        refused = await _refused(session, admin, data, None)
        assert isinstance(refused, SourceMatchInvalid) and refused.field == "url"


async def test_it_waits_for_a_scan_that_is_finishing(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(source_match_access, "LOCK_TIMEOUT_SECONDS", 1)
    async with db_factory() as session, db_factory() as holder:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        await holder.execute(lock_registration(exclusive=False))
        refused = await _refused(session, admin, RegistrationInput(url=URL, agreed=True), None)
        assert type(refused) is SourceMatchBusy
        await holder.rollback()
        assert (await register(session, admin)).generation == 1


def test_the_key_is_not_in_the_text_of_the_request() -> None:
    data = RegistrationInput(url=URL, api_key=KEY)
    assert URL in repr(data) and KEY not in repr(data)


async def test_only_a_super_admin_finds_the_address_in_the_audit_log(db_factory: Any) -> None:
    install_audit_listeners(db_factory)
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        boss = await people.actor("group_admin")
        address = "https://audited.example.com"
        row = await register(session, admin, address)
        await set_project(
            session,
            boss,
            people.project_id,
            enabled=True,
            expected="1.0",
            default_branch="main",
            agreed=True,
        )
        await delete_registration(session, admin, expected=registration_etag(row))
        query = AuditSearchQuery(q="audited.example.com")
        everything = await search_audit(session, actor=admin, query=query)
        assert {item.target_table for item in everything.items} == {"source_match_registrations"}
        # What GET /v1/audit asks for a group administrator.
        own = {people.team_id}
        seen = await search_audit(session, actor=boss, query=query, allowed_team_ids=own)
        assert seen.items == []
        mine = await search_audit(
            session, actor=boss, query=AuditSearchQuery(), allowed_team_ids=own
        )
        assert "source_match_projects" in {item.target_table for item in mine.items}


async def test_a_name_this_process_cannot_look_up_is_stored(db_factory: Any) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        row = await register(
            session, await people.actor("super_admin"), "https://unknown.example.com:8443/"
        )
        assert (row.url, row.host) == (
            "https://unknown.example.com:8443",
            "unknown.example.com:8443",
        )


async def test_the_key_is_encrypted_and_is_in_no_audit_row_or_log(
    db_factory: Any, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    install_audit_listeners(db_factory)
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        row = await register(session, admin, api_key=KEY)
        stored = row.api_key_encrypted
        assert stored is not None and KEY not in stored and decrypt_secret(stored) == KEY
        await register(session, admin, api_key=KEY + "2")
        diffs = (
            (
                await session.execute(
                    select(AuditLog.action, AuditLog.diff).where(
                        AuditLog.target_table == "source_match_registrations",
                        AuditLog.target_id == str(row.id),
                    )
                )
            )
            .tuples()
            .all()
        )
    assert len(diffs) == 2
    assert all(diff["api_key_encrypted"] == "***" or "***" in str(diff) for _, diff in diffs)
    text = str(diffs) + caplog.text + "".join(capsys.readouterr())
    assert KEY not in text and stored not in text
    assert str(admin.id) in str(diffs[0]), "who agreed"


async def test_a_change_at_the_same_address_keeps_the_key_and_the_projects(
    db_factory: Any,
) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        await register(session, admin, api_key=KEY)
        boss = await people.actor("group_admin")
        on = await set_project(
            session,
            boss,
            people.project_id,
            enabled=True,
            expected="1.0",
            default_branch="main",
            agreed=True,
        )
        assert on.active
        agreed_at = _rows()[0].agreed_at
        # The same address in another spelling, and nothing agreed to.
        row = await register(session, admin, "https://MATCH.example.com:443/", agreed=False)
        assert (row.generation, row.revision) == (1, 2)
        assert decrypt_secret(row.api_key_encrypted or "") == KEY
        assert row.agreed_at == agreed_at
        # None is "no key", which is not the same as saying nothing about it.
        row = await register(session, admin, api_key=None)
        assert row.api_key_encrypted is None
        choices = (await session.execute(select(SourceMatchProject))).scalars().all()
        assert [choice.state for choice in choices] == ["enabled"]


async def test_matching_every_project_has_to_be_agreed_to(db_factory: Any) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        await register(session, admin)
        wider = RegistrationInput(url=URL, apply_to="all")
        refused = await _refused(session, admin, wider, "1.1")
        assert isinstance(refused, SourceMatchInvalid) and refused.field == "agreed"
        row = await register(session, admin, apply_to="all")
        assert (row.generation, row.apply_to) == (1, "all")
        # It stays agreed to, and less needs no agreement.
        await register(session, admin, apply_to="all", agreed=False)
        await register(session, admin, apply_to="selected", agreed=False)


async def test_the_stored_key_never_goes_to_another_address(db_factory: Any) -> None:
    other = "https://other.example.com"
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        await register(session, admin, api_key=KEY)
        refused = await _refused(session, admin, RegistrationInput(url=other, agreed=True), "1.1")
        assert isinstance(refused, SourceMatchInvalid) and refused.field == "api_key"
        refused = await _refused(
            session, admin, RegistrationInput(url=other, api_key="another-key"), "1.1"
        )
        assert isinstance(refused, SourceMatchInvalid) and refused.field == "agreed"
        row = await register(session, admin, other, api_key="another-key")
        assert (row.generation, decrypt_secret(row.api_key_encrypted or "")) == (2, "another-key")
    closed, live = _rows()
    assert (closed.url, closed.api_key_encrypted, closed.enabled) == (URL, None, False)
    assert closed.deleted_at is not None and live.deleted_at is None


async def test_delete_and_register_again_starts_with_every_project_off(db_factory: Any) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        admin, boss = await people.actor("super_admin"), await people.actor("group_admin")
        await register(session, admin, api_key=KEY)
        await set_project(
            session,
            boss,
            people.project_id,
            enabled=True,
            expected="1.0",
            default_branch="main",
            agreed=True,
        )
        add_evidence(people.project_id, "lib")
        clean = (await make_project(session, team=people.team)).id
        add_evidence(clean)
        with pytest.raises(SourceMatchStale):
            await delete_registration(session, admin, expected="1.9")
        # Not kept from it by an engine that cannot match any more.
        assert await delete_registration(session, admin, expected="1.1") >= 1
        assert evidence_states(people.project_id) == {"main": "release_pending"}
        assert evidence_states(clean) == {}, "nothing in it to release"
        assert _rows()[0].api_key_encrypted is None
        assert await get_registration(session, admin) is None

        row = await register(session, admin)
        assert (row.generation, row.api_key_encrypted) == (2, None)
        assert evidence_states(people.project_id) == {"main": "release_pending"}
        await delete_registration(session, admin, expected="2.1")
        assert (await register(session, admin)).generation == 3, "never used twice"


@pytest.mark.parametrize("deleted", [False, True])
async def test_a_project_that_was_turned_off_stays_off_at_every_later_address(
    db_factory: Any, deleted: bool
) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        admin, boss = await people.actor("super_admin"), await people.actor("group_admin")
        off, on, untouched = [await make_project(session, team=people.team) for _ in range(3)]
        for project in (off, on, untouched):
            project.default_branch = "main"
        await session.commit()
        ids = {"off": off.id, "on": on.id, "untouched": untouched.id}
        await register(session, admin, apply_to="all")
        await set_project(session, boss, ids["off"], enabled=False, expected="1.0")
        await set_project(
            session,
            boss,
            ids["on"],
            enabled=True,
            expected="1.0",
            default_branch="main",
            agreed=True,
        )

        async def matched() -> dict[str, bool]:
            views = {name: await project_view(session, boss, id_) for name, id_ in ids.items()}
            return {name: view.active for name, view in views.items()}

        async def move(generation: int, apply_to: str = "all") -> None:
            if deleted:
                tag = registration_etag(await get_registration(session, admin))
                await delete_registration(session, admin, expected=tag)
            url = URL if deleted else f"https://match-{generation}.example.com"
            row = await register(session, admin, url, apply_to=apply_to)
            assert row.generation == generation

        assert await matched() == {"off": False, "on": True, "untouched": True}
        await move(2)
        assert await matched() == {"off": False, "on": True, "untouched": True}
        kept = await project_view(session, boss, ids["off"])
        assert (kept.choice, kept.etag) == ("excluded", "2.1")
        # What was turned on is not carried over: that was for another address.
        assert (await project_view(session, boss, ids["on"])).choice is None
        await move(3, "selected")
        assert await matched() == {"off": False, "on": False, "untouched": False}
        await move(4)
        assert await matched() == {"off": False, "on": True, "untouched": True}

        # Turned on by itself, it is not kept off by what it chose before.
        await set_project(
            session,
            boss,
            ids["off"],
            enabled=True,
            expected="4.1",
            default_branch="main",
            agreed=True,
        )
        await move(5)
        assert await matched() == {"off": True, "on": True, "untouched": True}
        choice = SourceMatchProject
        rows = (
            await session.execute(
                select(choice.generation, choice.state, choice.changed_by_user_id)
                .where(choice.project_id == ids["off"])
                .order_by(choice.generation)
            )
        ).all()
    assert [(g, s) for g, s, _ in rows] == [
        (1, "excluded"),
        (2, "excluded"),
        (3, "excluded"),
        (4, "enabled"),
    ]
    assert {who for *_, who in rows} == {boss.id}


async def test_a_project_turned_off_while_the_address_changes_is_not_sent_there(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second waits for the first. A choice made for the old address comes
    along, and one that comes after the change is refused, not dropped."""
    new = "https://match-2.example.com"
    async with db_factory() as moving, db_factory() as turning, db_factory() as watching:
        people = await People.make(moving)
        admin, boss = await people.actor("super_admin"), await people.actor("group_admin")
        projects = [await make_project(moving, team=people.team) for _ in range(2)]
        for project in projects:
            project.default_branch = "main"
        await moving.commit()
        first, second = [project.id for project in projects]
        await register(moving, admin, apply_to="all")

        async def held(session: Any, change: Any, other: Any) -> Any:
            """``change`` up to its commit, then ``other`` until it waits for it."""
            reached, go, commit = asyncio.Event(), asyncio.Event(), session.commit

            async def wait() -> None:
                reached.set()
                await go.wait()
                await commit()

            with monkeypatch.context() as patch:
                patch.setattr(session, "commit", wait)
                one = asyncio.create_task(change)
                await asyncio.wait_for(reached.wait(), 10)
                two = asyncio.create_task(other)
                async with asyncio.timeout(4):
                    while not await watching.scalar(
                        text(
                            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                            "AND NOT granted AND database = "
                            "(SELECT oid FROM pg_database WHERE datname = current_database())"
                        )
                    ):
                        assert not two.done(), "it did not wait"
                        await asyncio.sleep(0.02)
                go.set()
                return await asyncio.gather(one, two, return_exceptions=True)

        def off(project_id: Any) -> Any:
            return set_project(turning, boss, project_id, enabled=False, expected="1.0")

        with capture_logs() as logged:
            _, row = await held(turning, off(first), register(moving, admin, new, apply_to="all"))
        assert row.generation == 2
        (saved,) = [e for e in logged if e["event"] == "source_match_registration_saved"]
        assert saved["projects_kept_off"] == 1
        assert not (await project_view(watching, boss, first)).active
        assert (await project_view(watching, boss, second)).active

        change = register(moving, admin, URL, apply_to="all")
        late = set_project(turning, boss, second, enabled=False, expected="2.0")
        row, refused = await held(moving, change, late)
        assert row.generation == 3
        assert isinstance(refused, SourceMatchStale)
        await watching.rollback()
        assert not (await project_view(watching, boss, first)).active
        assert (await project_view(watching, boss, second)).active


async def test_pausing_and_resuming_moves_the_evidence_along(db_factory: Any) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        admin, boss = await people.actor("super_admin"), await people.actor("group_admin")
        await register(session, admin)
        await set_project(
            session,
            boss,
            people.project_id,
            enabled=True,
            expected="1.0",
            default_branch="main",
            agreed=True,
        )
        add_evidence(people.project_id, "lib")
        add_evidence(people.project_id, ref="clean")
        await register(session, admin, enabled=False)
        # The row that says "clean" stays beside the one that does not.
        assert evidence_states(people.project_id) == {
            "main": "release_pending",
            "clean": "release_pending",
        }
        await register(session, admin, enabled=True)
        assert set(evidence_states(people.project_id).values()) == {"active"}


async def test_kubernetes_takes_the_name_of_a_secret(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCAN_ENGINE_BACKEND", "kubernetes")
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        for changes, field in (
            ({"api_key": KEY, "secret_name": "match"}, "api_key"),
            ({}, "secret_name"),
            ({"secret_name": "Not_A_Name"}, "secret_name"),
        ):
            refused = await _refused(
                session, admin, RegistrationInput(url=URL, agreed=True, **changes), None
            )
            assert isinstance(refused, SourceMatchInvalid) and refused.field == field
        row = await register(session, admin, secret_name="match-1", secret_has_key=True)
        assert (row.secret_name, row.secret_has_key, row.api_key_encrypted) == (
            "match-1",
            True,
            None,
        )
        # The Secret holds the address, so its name says which one. Also after
        # the registration that used it is gone.
        await delete_registration(session, admin, expected=registration_etag(row))
        moved = RegistrationInput(
            url="https://other.example.com", secret_name="match-1", agreed=True
        )
        refused = await _refused(session, admin, moved, None)
        assert isinstance(refused, SourceMatchInvalid) and refused.field == "secret_name"
        assert (await register(session, admin, secret_name="match-1")).generation == 2


async def test_a_deployment_without_an_encryption_key_stores_nothing(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(_: str) -> str:
        raise SecretEncryptionError("no key")

    monkeypatch.setattr(service, "encrypt_secret", broken)
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        refused = await _refused(
            session, admin, RegistrationInput(url=URL, api_key=KEY, agreed=True), None
        )
        assert isinstance(refused, SourceMatchConflict)
        assert refused.reason == "encryption_key_missing" and KEY not in str(refused)
