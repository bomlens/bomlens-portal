# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Turning source matching on and off for a project and releasing its evidence:
who may, in what order it is refused, and what a second person decides on."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, update

from core.audit import install_audit_listeners
from core.db import sync_session_scope
from models import LicensePolicy, Organization, Project
from models.auth import AuditLog
from models.change_request import ChangeRequest
from models.source_match import SourceMatchEvidence
from schemas.scan import ProjectUpdate
from services import change_request_service as crs
from services import project_service, source_match_projects, source_match_registration
from services.project_service import update_project
from services.source_match_access import (
    SourceMatchBusy,
    SourceMatchConflict,
    SourceMatchError,
    SourceMatchForbidden,
    SourceMatchInvalid,
    SourceMatchProjectNotFound,
    SourceMatchStale,
)
from services.source_match_projects import project_view, release_evidence, set_project
from services.source_match_registration import (
    projects_matched_without_branch,
    projects_without_branch,
)
from services.source_match_switch import lock_project, lock_registration
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_project, make_scan, make_team, principal_for
from tests._source_match_settings import (
    People,
    add_evidence,
    evidence_states,
    one_registration,  # noqa: F401 - a fixture
    register,
)

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


async def _turn(
    session: Any, actor: Any, people: People, on: bool, expected: str | None = None, **more: Any
) -> Any:
    if expected is None:
        expected = (await project_view(session, actor, people.project_id)).etag
    given = {"default_branch": "main", "agreed": True, **more} if on else more
    return await set_project(
        session, actor, people.project_id, enabled=on, expected=expected, **given
    )


async def _refusal(call: Any) -> SourceMatchError:
    with pytest.raises(SourceMatchError) as info:
        await call
    return info.value


# ---------------------------------------------------------------------------
# On and off
# ---------------------------------------------------------------------------

CALLERS = {
    None: SourceMatchProjectNotFound,
    "group admin elsewhere": SourceMatchProjectNotFound,
    "viewer": SourceMatchForbidden,
    "developer": SourceMatchForbidden,
    "key": SourceMatchForbidden,
    "group_admin": None,
    "super_admin": None,
}


@pytest.mark.parametrize("state", ["ready", "nothing to act on", "wrong input"])
@pytest.mark.parametrize("caller", CALLERS)
async def test_who_may_change_it_is_answered_before_the_state(
    db_factory: Any, caller: str | None, state: str
) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        if caller == "group admin elsewhere":
            other = await make_team(session, organization=people.organization)
            user = await people.user(None)
            await make_membership(session, user=user, team=other, role="group_admin")
            actor = principal_for(
                user, team_ids=[other.id], role="group_admin", team_roles={other.id: "group_admin"}
            )
        elif caller == "key":
            actor = replace(await people.actor("group_admin"), via_api_key=True)
        else:
            actor = await people.actor(caller)
        if state != "nothing to act on":
            await register(session, admin)
            add_evidence(people.project_id, "lib")
        tag = "9.9" if state == "wrong input" else "1.0"
        expected = CALLERS[caller]

        async def turn_on() -> Any:
            return await _turn(session, actor, people, True, tag)

        async def release() -> Any:
            reason = "" if state == "wrong input" else "gone"
            return await release_evidence(session, actor, people.project_id, justification=reason)

        if expected is not None:
            for call in (release, turn_on):
                assert type(await _refusal(call())) is expected
        elif state == "ready":
            assert (await release()).released == 1
            assert (await turn_on()).active
        elif state == "nothing to act on":
            assert [getattr(await _refusal(c()), "reason", "") for c in (release, turn_on)] == [
                "no_evidence",
                "not_registered",
            ]
        else:
            assert type(await _refusal(release())) is SourceMatchInvalid
            assert type(await _refusal(turn_on())) is SourceMatchStale


@pytest.mark.parametrize(
    ("caller", "expected"),
    [
        (None, SourceMatchProjectNotFound),
        ("viewer", SourceMatchForbidden),
        ("developer", None),
    ],
)
async def test_who_may_read_it(db_factory: Any, caller: str | None, expected: Any) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        await register(session, await people.actor("super_admin"))
        actor = await people.actor(caller)
        if expected is None:
            view = await project_view(session, actor, people.project_id)
            # The address is for who can turn the match on (test_source_match_view).
            assert (view.host, view.choice, view.active) == (None, None, False)
        else:
            assert type(await _refusal(project_view(session, actor, people.project_id))) is expected


async def test_somebody_who_lost_the_role_while_waiting_changes_nothing(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        await register(session, await people.actor("super_admin"))
        add_evidence(people.project_id, "lib")
        boss = await people.actor("group_admin")
        asked: list[Any] = []
        real = crs.principal_of

        async def without_roles(*args: Any) -> Any:
            asked.append(args)
            fresh = await real(*args)
            return None if fresh is None else replace(fresh, team_ids=[], team_roles={})

        # What the database says once the locks are held.
        monkeypatch.setattr(crs, "principal_of", without_roles)
        for call in (
            _turn(session, boss, people, True, "1.0"),
            release_evidence(session, boss, people.project_id, justification="x"),
        ):
            assert type(await _refusal(call)) is SourceMatchProjectNotFound
        assert len(asked) == 2
        assert len(evidence_states(people.project_id)) == 1


async def test_turning_it_on_needs_the_default_branch(db_factory: Any) -> None:
    install_audit_listeners(db_factory)
    async with db_factory() as session:
        people = await People.make(session)
        await register(session, await people.actor("super_admin"))
        boss = await people.actor("group_admin")
        for given in (None, "  ", "a b", "../x"):
            refused = await _refusal(
                _turn(session, boss, people, True, "1.0", default_branch=given)
            )
            assert isinstance(refused, SourceMatchInvalid) and refused.field == "default_branch"
        refused = await _refusal(_turn(session, boss, people, True, "1.0", agreed=False))
        assert isinstance(refused, SourceMatchInvalid) and refused.field == "agreed"

        view = await _turn(session, boss, people, True, "1.0", default_branch="develop")
        assert (view.choice, view.active, view.etag) == ("enabled", True, "1.1")
        assert (view.default_branch, view.confirmed_branch) == ("develop", "develop")
        assert not view.default_branch_changed
        with sync_session_scope() as fresh:
            project = fresh.get(Project, people.project_id)
            assert project is not None and project.default_branch == "develop"
        actions = (
            (
                await session.execute(
                    select(AuditLog.target_table).where(AuditLog.group_id == people.team_id)
                )
            )
            .scalars()
            .all()
        )
        assert {"projects", "source_match_projects"} <= set(actions)

        await session.execute(
            update(Project).where(Project.id == people.project_id).values(default_branch="trunk")
        )
        await session.commit()
        assert (await project_view(session, boss, people.project_id)).default_branch_changed


async def test_the_branch_the_host_gave_is_proposed(db_factory: Any) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        await register(session, await people.actor("super_admin"))
        boss = await people.actor("group_admin")
        scan = await make_scan(session, project=people.project, status="succeeded")
        scan.fetched_branch = "trunk"
        await session.commit()
        view = await project_view(session, boss, people.project_id)
        assert (view.fetched_branch, view.default_branch_differs_from_host) == ("trunk", False)
        view = await _turn(session, boss, people, True, default_branch="main")
        assert view.default_branch_differs_from_host
        view = await _turn(session, boss, people, True, default_branch="trunk")
        assert not view.default_branch_differs_from_host


async def test_an_engine_that_cannot_match_or_a_demo_turns_nothing_on(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        await register(session, await people.actor("super_admin"))
        boss = await people.actor("group_admin")
        monkeypatch.setenv("DEMO_READ_ONLY", "true")
        assert type(await _refusal(_turn(session, boss, people, True, "9.9"))) in (
            SourceMatchForbidden,
            SourceMatchProjectNotFound,
        )
        monkeypatch.delenv("DEMO_READ_ONLY")
        monkeypatch.setenv("SCAN_ENGINE", "inprocess")
        refused = await _refusal(_turn(session, boss, people, True, "9.9"))
        assert isinstance(refused, SourceMatchConflict) and refused.reason == "engine_unsupported"
        # Off is always possible.
        assert (await _turn(session, boss, people, False)).choice == "excluded"


async def test_another_default_branch_brings_the_stored_priorities_up_to_date(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    changed: list[Any] = []
    real = project_service.main_line_changed

    async def noted(session: Any, project_id: Any) -> None:
        changed.append(project_id)
        await real(session, project_id)

    monkeypatch.setattr(source_match_projects, "main_line_changed", noted)
    async with db_factory() as session:
        people = await People.make(session)
        await register(session, await people.actor("super_admin"))
        boss = await people.actor("group_admin")
        # A project without a branch is on ``main`` already.
        await _turn(session, boss, people, True, default_branch="main")
        assert changed == []
        await _turn(session, boss, people, True, default_branch="develop")
        assert changed == [people.project_id]


async def test_an_archived_project_is_turned_off_and_released_but_not_on(db_factory: Any) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        await register(session, await people.actor("super_admin"))
        boss = await people.actor("group_admin")
        await _turn(session, boss, people, True)
        add_evidence(people.project_id, "lib")
        await session.execute(
            update(Project)
            .where(Project.id == people.project_id)
            .values(archived_at=datetime.now(UTC))
        )
        await session.commit()
        refused = await _refusal(_turn(session, boss, people, True))
        assert isinstance(refused, SourceMatchConflict) and refused.reason == "project_archived"
        assert (await _turn(session, boss, people, False)).choice == "excluded"
        released = await release_evidence(session, boss, people.project_id, justification="x")
        assert released.released == 1


async def test_the_project_settings_move_the_evidence_along(db_factory: Any) -> None:
    """Under ``all`` a project without a default branch is not matched, and the
    branch can be changed outside source matching as well."""
    async with db_factory() as session:
        people = await People.make(session)
        await register(session, await people.actor("super_admin"), apply_to="all")
        boss = await people.actor("group_admin")
        await _save(session, boss, people, default_branch="main")
        add_evidence(people.project_id, "lib")
        await _save(session, boss, people, description="as it was")
        assert evidence_states(people.project_id) == {"main": "active"}
        await _save(session, boss, people, default_branch=None)
        assert evidence_states(people.project_id) == {"main": "release_pending"}
        await _save(session, boss, people, default_branch="main")
        assert evidence_states(people.project_id) == {"main": "active"}


async def test_the_project_settings_wait_for_a_scan_that_is_finishing(db_factory: Any) -> None:
    async with db_factory() as session, db_factory() as holder:
        people = await People.make(session)
        boss = await people.actor("group_admin")
        for branch, held in (
            ("main", lock_registration(exclusive=True)),
            ("develop", lock_project(people.project_id, exclusive=False)),
        ):
            await holder.execute(held)
            await _save(session, boss, people, description="needs no lock")
            waiting = asyncio.create_task(_save(session, boss, people, default_branch=branch))
            done, _ = await asyncio.wait({waiting}, timeout=1)
            assert not done
            await holder.rollback()
            await asyncio.wait_for(waiting, 20)
            # The form sends the stored branch with every save: nothing to wait for.
            await holder.execute(held)
            await _save(session, boss, people, default_branch=branch, description=branch)
            await holder.rollback()


async def test_a_branch_without_a_find_keeps_its_evidence_while_matched(db_factory: Any) -> None:
    """The empty row says that the branch was clean."""
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        row = await register(session, admin)
        boss = await people.actor("group_admin")
        await _turn(session, boss, people, True)
        add_evidence(people.project_id)
        await _turn(session, boss, people, True)
        await register(session, admin, apply_to="all")
        assert evidence_states(people.project_id) == {"main": "active"}
        await _turn(session, boss, people, False)
        assert evidence_states(people.project_id) == {}
        assert row.generation == 1


async def test_off_works_without_a_registration(db_factory: Any) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        boss = await people.actor("group_admin")
        view = await _turn(session, boss, people, False, "none")
        assert (view.choice, view.host, view.etag) == (None, None, "none")


async def test_every_project_but_those_turned_off_and_those_without_a_branch(
    db_factory: Any,
) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        await session.execute(
            update(Project).where(Project.id == people.project_id).values(default_branch=" ")
        )
        await session.commit()
        await register(session, await people.actor("super_admin"), apply_to="all")
        boss = await people.actor("group_admin")
        assert not (await project_view(session, boss, people.project_id)).active
        await session.execute(
            update(Project).where(Project.id == people.project_id).values(default_branch="main")
        )
        await session.commit()
        assert (await project_view(session, boss, people.project_id)).active
        assert not (await _turn(session, boss, people, False)).active
        assert (await _turn(session, boss, people, True)).active


async def test_projects_left_out_for_want_of_a_branch_are_named(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        admin = await people.actor("super_admin")
        boss = await people.actor("group_admin")

        async def named() -> tuple[int, set[Any]]:
            found = await projects_without_branch(session, admin)
            return found.count, {name for _, name in found.named}

        assert await named() == (0, set())
        await register(session, admin)
        assert await named() == (0, set())
        await register(session, admin, apply_to="all")
        # Other tests' projects are here too, so it is what changes that counts.
        monkeypatch.setattr(source_match_registration, "MAX_NAMED_PROJECTS", 1_000_000)
        extra = [await make_project(session, team=people.team, name=f"p{n}") for n in range(3)]
        archived = await make_project(session, team=people.team, name="gone", archived=True)
        ids = [project.id for project in extra]
        count, names = await named()
        assert {"p0", "p1", "p2"} <= names and archived.name not in names
        assert count == len((await projects_without_branch(session, admin)).named)
        await session.execute(
            update(Project).where(Project.id == ids[0]).values(default_branch="main")
        )
        await session.commit()
        await set_project(session, boss, ids[1], enabled=False, expected="1.0")
        after = await projects_without_branch(session, admin)
        left = {project_id for project_id, _ in after.named}
        assert (after.count, left & set(ids)) == (count - 2, {ids[2]})
        monkeypatch.setattr(source_match_registration, "MAX_NAMED_PROJECTS", 1)
        few = await projects_without_branch(session, admin)
        assert (few.count, len(few.named)) == (count - 2, 1)
        with pytest.raises(SourceMatchError):
            await projects_without_branch(session, boss)


@pytest.mark.parametrize("apply_to", ["selected", "all"])
async def test_projects_matched_without_a_branch_are_named(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch, apply_to: str
) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        admin, boss = await people.actor("super_admin"), await people.actor("group_admin")
        monkeypatch.setattr(source_match_registration, "MAX_NAMED_PROJECTS", 1_000_000)

        async def named() -> bool:
            found = await projects_matched_without_branch(session, admin)
            assert found.count == len(found.named)
            return people.project_id in {project_id for project_id, _ in found.named}

        async def store(branch: str | None) -> None:
            await session.execute(
                update(Project).where(Project.id == people.project_id).values(default_branch=branch)
            )
            await session.commit()

        assert not await named()
        await register(session, admin, apply_to=apply_to)
        await store(None)
        # Nobody turned it on by itself.
        assert not await named()
        await _turn(session, boss, people, True)
        assert not await named()
        for taken in (None, "  "):
            await store(taken)
            assert await named()
            assert (await project_view(session, boss, people.project_id)).active
        await _turn(session, boss, people, False)
        assert not await named()
        with pytest.raises(SourceMatchError):
            await projects_matched_without_branch(session, boss)


# ---------------------------------------------------------------------------
# Release
# ---------------------------------------------------------------------------


def _set_components(project_id: Any, change: Any) -> None:
    with sync_session_scope() as fresh:
        row = fresh.scalars(
            select(SourceMatchEvidence).where(SourceMatchEvidence.project_id == project_id)
        ).one()
        row.components = change([dict(item) for item in row.components])
        fresh.commit()


async def test_what_blocks_is_named_first(db_factory: Any) -> None:
    def crowd(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        fine = [
            {**items[0], "purl": f"pkg:github/a/{n:03}@1", "name": f"a{n:03}", "licenses": ["MIT"]}
            for n in range(60)
        ]
        vulnerable = {
            **fine[0],
            "purl": "pkg:github/z/cve@1",
            "name": "cve",
            "critical_cves": [f"CVE-2026-{n}" for n in range(1000, 1030)],
        }
        return [*fine, vulnerable, *items]

    async with db_factory() as session:
        people, boss, _ = await _with_evidence(session, "all")
        _set_components(people.project_id, crowd)
        asked = await release_evidence(session, boss, people.project_id, justification="x")
        assert asked.change_request is not None
        said = asked.change_request.payload
        assert (said["component_count"], said["blocking_count"]) == (63, 3)
        assert len(said["components"]) == 50
        assert [item["name"] for item in said["components"][:4]] == ["lib", "other", "cve", "a000"]
        assert said["components"][0]["forbidden_licenses"] == ["GPL-3.0-only"]
        assert said["components"][2]["forbidden_licenses"] == []
        assert len(said["components"][2]["critical_cves"]) == 20
        assert said["components"][2]["critical_cve_count"] == 30


async def test_every_blocking_library_is_counted(db_factory: Any) -> None:
    def crowd(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**items[0], "purl": f"pkg:github/a/{n:03}@1", "critical_cves": ["CVE-2026-1000"]}
            for n in range(60)
        ]

    async with db_factory() as session:
        people, boss, _ = await _with_evidence(session, "all")
        _set_components(people.project_id, crowd)
        asked = await release_evidence(session, boss, people.project_id, justification="x")
        assert asked.change_request is not None
        said = asked.change_request.payload
        assert (said["blocking_count"], len(said["components"])) == (60, 50)


async def test_what_blocks_follows_the_policy_in_force(db_factory: Any) -> None:
    async with db_factory() as session:
        people, boss, _ = await _with_evidence(session, "all")
        session.add(
            LicensePolicy(
                organization_id=people.organization_id,
                group_id=people.team_id,
                category_overrides={"GPL-3.0-only": "allowed"},
                enabled=True,
            )
        )
        await session.commit()
        asked = await release_evidence(session, boss, people.project_id, justification="x")
        assert asked.change_request is not None
        assert asked.change_request.payload["blocking_count"] == 0


async def _save(session: Any, actor: Any, people: People, **changes: Any) -> None:
    await update_project(
        session, project_id=people.project_id, payload=ProjectUpdate(**changes), actor=actor
    )


async def _with_evidence(session: Any, approval: str) -> tuple[People, Any, Any]:
    """A project that was matched and is off now, and two group admins."""
    people = await People.make(session, approval=approval)
    await register(session, await people.actor("super_admin"))
    boss, second = await people.actor("group_admin"), await people.actor("group_admin")
    await _turn(session, boss, people, True)
    add_evidence(people.project_id, "lib", "other")
    await _turn(session, boss, people, False)
    assert evidence_states(people.project_id) == {"main": "release_pending"}
    return people, boss, second


async def _revision(session: Any, people: People) -> int:
    value = await session.scalar(
        select(Organization.policy_revision)
        .join(Project, Project.id == people.project_id)
        .where(Organization.id == people.organization_id)
        .execution_options(populate_existing=True)
    )
    return int(value)


async def test_it_is_not_released_while_matching_is_on(db_factory: Any) -> None:
    async with db_factory() as session:
        people, boss, _ = await _with_evidence(session, "off")
        await _turn(session, boss, people, True)
        assert evidence_states(people.project_id) == {"main": "active"}
        refused = await _refusal(
            release_evidence(session, boss, people.project_id, justification="x")
        )
        assert isinstance(refused, SourceMatchConflict) and refused.reason == "matching_on"


@pytest.mark.parametrize("reason", ["", "   ", "x" * 2001])
async def test_a_release_says_why(db_factory: Any, reason: str) -> None:
    async with db_factory() as session:
        people, boss, _ = await _with_evidence(session, "off")
        refused = await _refusal(
            release_evidence(session, boss, people.project_id, justification=reason)
        )
        assert isinstance(refused, SourceMatchInvalid) and refused.field == "justification"


async def test_off_releases_at_once_and_says_so_in_the_audit_log(db_factory: Any) -> None:
    async with db_factory() as session:
        people, boss, _ = await _with_evidence(session, "off")
        before = await _revision(session, people)
        done = await release_evidence(session, boss, people.project_id, justification="removed")
        assert (done.released, done.change_request) == (1, None)
        assert evidence_states(people.project_id) == {}
        assert await _revision(session, people) == before
        row = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.action == "source_match.evidence_released",
                    AuditLog.target_id == str(people.project_id),
                )
            )
        ).scalar_one()
        assert row.group_id == people.team_id
        assert row.diff["justification"] == "removed" and row.diff["component_count"] == 2
        assert [item["name"] for item in row.diff["components"]] == ["lib", "other"]


@pytest.mark.parametrize("approval", ["loosening_only", "all"])
async def test_a_second_administrator_decides(db_factory: Any, approval: str) -> None:
    async with db_factory() as session:
        people, boss, second = await _with_evidence(session, approval)
        developer = await people.actor("developer")
        asked = await release_evidence(session, boss, people.project_id, justification="removed")
        request = asked.change_request
        assert request is not None and asked.released == 0
        assert (request.target_kind, request.classification) == ("source_match", "loosening")
        request_id = request.id
        assert len(evidence_states(people.project_id)) == 1
        view = await project_view(session, boss, people.project_id)
        assert view.release_request_id == request_id
        # One about decisions is open beside it and is not taken for it.
        with sync_session_scope() as other:
            other.execute(
                update(ChangeRequest)
                .where(ChangeRequest.id == request_id)
                .values(target_key="bundle:0123")
            )
            other.commit()
        view = await project_view(session, boss, people.project_id)
        assert view.release_request_id is None
        with sync_session_scope() as other:
            other.execute(
                update(ChangeRequest).where(ChangeRequest.id == request_id).values(target_key="")
            )
            other.commit()

        again = await _refusal(
            release_evidence(session, boss, people.project_id, justification="removed")
        )
        assert isinstance(again, SourceMatchConflict) and again.reason == "already_open"
        with pytest.raises(crs.ChangeRequestSelfDecision):
            await crs.decide_request(session, boss, request_id, approve=True)
        with pytest.raises(crs.ChangeRequestForbidden):
            await crs.decide_request(session, developer, request_id, approve=True)

        # Another pending policy request must not be outdated by this one.
        before = await _revision(session, people)
        decided = await crs.decide_request(session, second, request_id, approve=True)
        assert decided.state == "applied"
        assert await _revision(session, people) == before
        assert evidence_states(people.project_id) == {}


async def test_a_rejected_request_leaves_the_evidence(db_factory: Any) -> None:
    async with db_factory() as session:
        people, boss, second = await _with_evidence(session, "all")
        asked = await release_evidence(session, boss, people.project_id, justification="x")
        assert asked.change_request is not None
        await crs.decide_request(session, second, asked.change_request.id, approve=False)
        assert len(evidence_states(people.project_id)) == 1


@pytest.mark.parametrize(
    ("event", "refusal"),
    [
        ("newer evidence", crs.ChangeRequestApplyUnavailable),
        ("another critical CVE", crs.ChangeRequestApplyUnavailable),
        ("another branch's evidence", crs.ChangeRequestApplyUnavailable),
        ("matching on again", crs.ChangeRequestApplyUnavailable),
        ("all of it gone", crs.ChangeRequestApplyUnavailable),
        ("expired", crs.ChangeRequestExpired),
        ("policy changed", crs.ChangeRequestRevisionConflict),
        ("requester demoted", crs.ChangeRequestRequesterUnauthorized),
        ("some of it gone", None),
    ],
)
async def test_what_happened_since_it_was_asked(
    db_factory: Any, event: str, refusal: type[Exception] | None
) -> None:
    async with db_factory() as session:
        people, boss, second = await _with_evidence(session, "loosening_only")
        extra = add_evidence(people.project_id, "extra", ref="gone")
        asked = await release_evidence(session, boss, people.project_id, justification="x")
        assert asked.change_request is not None
        request_id = asked.change_request.id
        evidence = update(SourceMatchEvidence).where(
            SourceMatchEvidence.project_id == people.project_id
        )
        if event == "newer evidence":
            await session.execute(evidence.values(scan_created_at=datetime.now(UTC)))
        elif event == "another critical CVE":
            with sync_session_scope() as fresh:
                main = fresh.scalars(
                    select(SourceMatchEvidence).where(
                        SourceMatchEvidence.project_id == people.project_id,
                        SourceMatchEvidence.ref == "main",
                    )
                ).one()
                main.components = [
                    {**item, "critical_cves": ["CVE-2026-1"]} for item in main.components
                ]
                fresh.commit()
        elif event == "another branch's evidence":
            add_evidence(people.project_id, "new", ref="feature")
        elif event == "matching on again":
            await _turn(session, boss, people, True)
        elif event in ("all of it gone", "some of it gone"):
            rows = select(SourceMatchEvidence).where(
                SourceMatchEvidence.project_id == people.project_id
            )
            if event == "some of it gone":
                rows = rows.where(SourceMatchEvidence.id == extra)
            for row in (await session.execute(rows)).scalars().all():
                await session.delete(row)
        elif event == "expired":
            past = datetime.now(UTC) - timedelta(days=20)
            await session.execute(
                update(ChangeRequest)
                .where(ChangeRequest.id == request_id)
                .values(created_at=past, expires_at=past + timedelta(days=14))
            )
        elif event == "policy changed":
            await session.execute(
                update(Organization)
                .where(Organization.id == people.organization_id)
                .values(policy_revision=Organization.policy_revision + 1)
            )
        elif event == "requester demoted":
            from models.auth import Membership

            await session.execute(
                update(Membership).where(Membership.user_id == boss.id).values(role="developer")
            )
        await session.commit()
        left = evidence_states(people.project_id)
        if refusal is None:
            await crs.decide_request(session, second, request_id, approve=True)
            assert evidence_states(people.project_id) == {}
            return
        with pytest.raises(refusal):
            await crs.decide_request(session, second, request_id, approve=True)
        assert evidence_states(people.project_id) == left
        with sync_session_scope() as fresh:
            stored = fresh.get(ChangeRequest, request_id)
            assert stored is not None and stored.state == "pending"


async def test_an_expired_request_does_not_stand_in_the_way(db_factory: Any) -> None:
    async with db_factory() as session:
        people, boss, _ = await _with_evidence(session, "all")
        asked = await release_evidence(session, boss, people.project_id, justification="x")
        assert asked.change_request is not None
        first = asked.change_request.id
        past = datetime.now(UTC) - timedelta(days=20)
        await session.execute(
            update(ChangeRequest)
            .where(ChangeRequest.id == first)
            .values(created_at=past, expires_at=past + timedelta(days=14))
        )
        await session.commit()
        asked = await release_evidence(session, boss, people.project_id, justification="y")
        assert asked.change_request is not None and asked.change_request.id != first


async def test_with_change_requests_switched_off_nothing_is_released(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with db_factory() as session:
        people, boss, _ = await _with_evidence(session, "all")
        monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
        refused = await _refusal(
            release_evidence(session, boss, people.project_id, justification="x")
        )
        assert isinstance(refused, SourceMatchConflict)
        assert refused.reason == "change_requests_disabled"
        assert len(evidence_states(people.project_id)) == 1


async def test_two_administrators_approve_at_once(db_factory: Any) -> None:
    async with db_factory() as session:
        people, boss, second = await _with_evidence(session, "all")
        third = await people.actor("group_admin")
        asked = await release_evidence(session, boss, people.project_id, justification="x")
        assert asked.change_request is not None
        request_id = asked.change_request.id

    async def decide(actor: Any) -> str:
        async with db_factory() as own:
            try:
                await crs.decide_request(own, actor, request_id, approve=True)
            except crs.ChangeRequestClosed:
                return "closed"
            return "applied"

    assert sorted(await asyncio.gather(decide(second), decide(third))) == ["applied", "closed"]


async def test_two_changes_of_one_project_at_once(db_factory: Any) -> None:
    """Both read the same tag; the second one is told."""
    async with db_factory() as session:
        people = await People.make(session)
        await register(session, await people.actor("super_admin"))
        bosses = [await people.actor("group_admin") for _ in range(2)]

    async def turn(actor: Any) -> str:
        async with db_factory() as own:
            try:
                await _turn(own, actor, people, True, "1.0")
            except SourceMatchStale:
                return "stale"
            return "on"

    assert sorted(await asyncio.gather(*map(turn, bosses))) == ["on", "stale"]


async def test_a_lock_that_is_not_let_go_is_reported_as_busy(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import source_match_access
    from services.source_match_switch import lock_project

    monkeypatch.setattr(source_match_access, "LOCK_TIMEOUT_SECONDS", 1)
    async with db_factory() as session, db_factory() as holder:
        people = await People.make(session)
        await register(session, await people.actor("super_admin"))
        boss = await people.actor("group_admin")
        # What a scan that is finishing holds.
        await holder.execute(lock_project(people.project_id, exclusive=False))
        assert type(await _refusal(_turn(session, boss, people, True, "1.0"))) is SourceMatchBusy
        await holder.rollback()
        assert (await _turn(session, boss, people, True, "1.0")).active
