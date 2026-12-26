# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-15: observation period counts on real Postgres.

What this pins:

* the switch: with ``GATE_CHECKS_ENABLED`` off the route answers as a path
  that does not exist and leaves the OpenAPI document;
* a commit counts once, by its newest head; demoted rows, blocking gates and
  verdicts outside the window do not count;
* the counts equal what the stored verdict rows say, and the projects they
  reach are the live projects the move and delete preview reaches (archived
  projects are left out by both);
* scoping: a member sees their groups' subtree, an outsider nothing, a hidden
  group answers 404, a project-scoped key sees its project only;
* the query reads the JSON ``check_record`` writes.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from core.security import create_access_token
from models import GateVerdict, Project, User
from models.security_check_vocab import CHECK_TYPE_VALUES
from services.gate_checks import CheckResult
from services.gate_observation_service import observation_counts
from services.gate_verdict_service import record_verdict, status_name_for
from services.policy_loosening_preview import preview_delete
from services.security_check_policy import ResolvedCheckPolicy
from tests._check_policies import PolicyWorld, principal, seed_policy_world
from tests._db_required import migrate_to_head
from tests._helpers import make_project

pytestmark = pytest.mark.integration

URL = "/v1/gate-verdicts/observation-counts"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def app():
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture(autouse=True)
def _enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")


@pytest.fixture
async def world(db_factory) -> PolicyWorld:
    async with db_factory() as session:
        return await seed_policy_world(session)


def _bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


def _sha(label: str) -> str:
    return hashlib.sha1(label.encode()).hexdigest()


def _gate(check_type: str, mode: str, verdict: str) -> dict[str, Any]:
    state = {"fail": "violation", "pass": "pass", "pending": "processing"}[verdict]
    return {
        "check_type": check_type,
        "state": state,
        "verdict": verdict,
        "policy": {"enforcement_mode": mode},
    }


async def _verdict(
    db_factory,
    project: Project,
    commit: str,
    *gates: dict[str, Any],
    age_days: float = 0,
) -> uuid.UUID:
    async with db_factory() as session:
        loaded = await session.get(Project, project.id)
        row = await record_verdict(
            session,
            project_id=project.id,
            commit_sha=_sha(commit),
            status_name=await status_name_for(session, loaded),
            checks=list(gates),
            overall="fail",
            target_state="failure",
        )
        if age_days:
            await session.execute(
                update(GateVerdict)
                .where(GateVerdict.id == row.id)
                .values(created_at=datetime.now(UTC) - timedelta(days=age_days))
            )
        await session.commit()
        return row.id


def _by_type(rows: list[dict[str, Any]]) -> dict[str, tuple[int, int, int, int]]:
    return {
        r["check_type"]: (
            r["observed_commits"],
            r["would_block_commits"],
            r["observed_projects"],
            r["would_block_projects"],
        )
        for r in rows
    }


async def _get(client: AsyncClient, user: User, **params: Any) -> dict[str, Any]:
    response = await client.get(
        URL, params={k: str(v) for k, v in params.items()}, headers=_bearer(user)
    )
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


async def _seed(db_factory, world: PolicyWorld) -> None:
    g, root, sib = world.p_grand, world.p_root, world.p_sibling
    await _verdict(
        db_factory,
        g,
        "a",
        _gate("sast", "observe", "fail"),
        _gate("iac", "warn", "fail"),
        _gate("sca", "block", "fail"),
    )
    await _verdict(db_factory, g, "b", _gate("sast", "observe", "pass"))
    # A newer verdict of the same commit replaces the older one.
    await _verdict(db_factory, g, "c", _gate("sast", "observe", "fail"))
    await _verdict(db_factory, g, "c", _gate("sast", "observe", "pass"))
    # Waiting for a run is not a block.
    await _verdict(db_factory, g, "d", _gate("sast", "warn", "pending"))
    await _verdict(db_factory, g, "old", _gate("sast", "observe", "fail"), age_days=40)
    await _verdict(db_factory, root, "a", _gate("sast", "observe", "fail"))
    await _verdict(db_factory, sib, "a", _gate("dast", "warn", "fail"))


async def test_a_stored_gate_outside_the_vocabulary_is_left_out(
    client: AsyncClient, db_factory, world: PolicyWorld
) -> None:
    await _verdict(
        db_factory,
        world.p_root,
        "a",
        _gate("fuzzing", "observe", "fail"),
        {"state": "violation", "verdict": "fail", "policy": {"enforcement_mode": "observe"}},
        _gate("sast", "observe", "fail"),
    )
    await _verdict(db_factory, world.p_sibling, "a", _gate("fuzzing", "warn", "fail"))
    body = await _get(client, world.super_admin, organization_id=world.org.id)
    assert list(_by_type(body["totals"])) == list(CHECK_TYPE_VALUES)
    assert _by_type(body["totals"])["sast"] == (1, 1, 1, 1)
    assert [g["group_id"] for g in body["groups"]] == [str(world.root.id)]


async def test_switched_off_the_path_is_unknown(
    client: AsyncClient, app, world: PolicyWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "false")
    headers = _bearer(world.super_admin)
    unknown = await client.get("/v1/gate-verdicts/nope", headers=headers)
    response = await client.get(URL, headers=headers)
    assert response.status_code == 404
    assert response.json() == {**unknown.json(), "instance": URL}
    app.openapi_schema = None
    assert URL not in app.openapi()["paths"]
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    assert URL in app.openapi()["paths"]


async def test_counts_follow_the_newest_head_of_each_commit(
    client: AsyncClient, db_factory, world: PolicyWorld
) -> None:
    await _seed(db_factory, world)
    body = await _get(client, world.root_admin, organization_id=world.org.id)

    assert body["window_days"] == 30
    totals = _by_type(body["totals"])
    assert list(totals) == list(CHECK_TYPE_VALUES)
    # sast: grand a(fail), b(pass), c(pass, the newer), d(pending); root a(fail).
    assert totals["sast"] == (5, 2, 2, 2)
    assert totals["iac"] == (1, 1, 1, 1)
    assert totals["dast"] == (1, 1, 1, 1)
    assert totals["sca"] == (0, 0, 0, 0)  # it blocks already
    groups = {g["group_id"]: _by_type(g["gates"]) for g in body["groups"]}
    assert groups == {
        str(world.grand.id): {"sast": (4, 1, 1, 1), "iac": (1, 1, 1, 1)},
        str(world.root.id): {"sast": (1, 1, 1, 1)},
        str(world.sibling.id): {"dast": (1, 1, 1, 1)},
    }


async def test_counts_equal_the_stored_head_rows(
    client: AsyncClient, db_factory, world: PolicyWorld
) -> None:
    await _seed(db_factory, world)
    since = datetime.now(UTC) - timedelta(days=30)
    projects = [world.p_grand.id, world.p_root.id, world.p_sibling.id]
    async with db_factory() as session:
        rows = (
            await session.execute(
                select(GateVerdict).where(
                    GateVerdict.project_id.in_(projects),
                    GateVerdict.is_head.is_(True),
                    GateVerdict.created_at >= since,
                )
            )
        ).scalars()
        expected: dict[str, list[int]] = {}
        for row in rows:
            for gate in row.checks:
                if gate["policy"]["enforcement_mode"] != "block":
                    entry = expected.setdefault(gate["check_type"], [0, 0])
                    entry[0] += 1
                    entry[1] += gate["verdict"] == "fail"
    body = await _get(client, world.super_admin, organization_id=world.org.id)
    got = {name: [v[0], v[1]] for name, v in _by_type(body["totals"]).items() if v[0]}
    assert got == expected


async def test_the_window_is_bounded_and_applied(
    client: AsyncClient, db_factory, world: PolicyWorld
) -> None:
    await _seed(db_factory, world)
    wide = await _get(client, world.root_admin, organization_id=world.org.id, days=41)
    assert _by_type(wide["totals"])["sast"] == (6, 3, 2, 2)
    narrow = await _get(client, world.root_admin, organization_id=world.org.id, days=39)
    assert _by_type(narrow["totals"])["sast"] == (5, 2, 2, 2)
    for days in (0, 91, -1, "x"):
        response = await client.get(
            URL, params={"days": str(days)}, headers=_bearer(world.root_admin)
        )
        assert response.status_code == 422, days
    assert (await _get(client, world.root_admin, days=90))["window_days"] == 90


async def test_scoping_follows_what_the_caller_can_read(
    client: AsyncClient, db_factory, world: PolicyWorld
) -> None:
    await _seed(db_factory, world)

    child = await _get(client, world.viewer)
    assert [g["group_id"] for g in child["groups"]] == [str(world.grand.id)]
    assert _by_type(child["totals"])["sast"] == (4, 1, 1, 1)

    outsider = await _get(client, world.outsider, organization_id=world.org.id)
    assert outsider["groups"] == []
    assert all(t["observed_commits"] == 0 for t in outsider["totals"])

    scoped = await _get(client, world.root_admin, group_id=world.child.id)
    assert [g["group_id"] for g in scoped["groups"]] == [str(world.grand.id)]
    whole = await _get(client, world.root_admin, group_id=world.root.id)
    assert _by_type(whole["totals"])["sast"] == (5, 2, 2, 2)
    other = await _get(client, world.super_admin, organization_id=world.other_org.id)
    assert other["groups"] == []

    for user, group_id in (
        (world.viewer, world.sibling.id),
        (world.viewer, world.root.id),
        (world.outsider, world.child.id),
        (world.super_admin, uuid.uuid4()),
    ):
        response = await client.get(URL, params={"group_id": str(group_id)}, headers=_bearer(user))
        assert response.status_code == 404, (user.email, group_id)


async def test_with_the_cascade_off_a_group_is_alone(
    client: AsyncClient,
    db_factory,
    world: PolicyWorld,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _seed(db_factory, world)
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    body = await _get(client, world.super_admin, group_id=world.root.id)
    assert [g["group_id"] for g in body["groups"]] == [str(world.root.id)]


async def test_anonymous_is_refused(client: AsyncClient) -> None:
    assert (await client.get(URL)).status_code == 401


async def test_a_project_key_counts_its_project_only(db_factory, world: PolicyWorld) -> None:
    await _seed(db_factory, world)
    async with db_factory() as session:
        actor = replace(
            await principal(session, world.root_admin), api_key_project_id=world.p_root.id
        )
        found = await observation_counts(session, actor, organization_id=world.org.id)
    assert [gid for gid, _ in found.groups] == [world.root.id]


async def test_archived_projects_are_left_out_though_the_preview_counts_them(
    client: AsyncClient, db_factory, world: PolicyWorld
) -> None:
    async with db_factory() as session:
        second = await make_project(session, team=world.grand)
        archived = await make_project(session, team=world.grand)
    for project in (world.p_grand, second, archived):
        await _verdict(db_factory, project, "a", _gate("sast", "observe", "fail"))
    async with db_factory() as session:
        await session.execute(
            update(Project).where(Project.id == archived.id).values(archived_at=datetime.now(UTC))
        )
        await session.commit()
        preview = await preview_delete(
            session, organization_id=world.org.id, group_id=world.child.id
        )

    body = await _get(client, world.super_admin, group_id=world.child.id)
    assert _by_type(body["totals"])["sast"] == (2, 2, 2, 2)
    assert preview.affected_project_count == 3


async def test_the_query_reads_what_check_record_writes(
    client: AsyncClient, db_factory, world: PolicyWorld
) -> None:
    result = CheckResult(
        check_type="sast",
        state="violation",
        verdict="fail",
        policy=ResolvedCheckPolicy(
            check_type="sast",
            block_severity="critical",
            enforcement_mode="observe",
            missing_run_mode="failed",
            commit_status_enforcement_mode="observe",
            commit_status_observe_reason="no_protected_verdict_key",
        ),
    )
    async with db_factory() as session:
        project = await session.get(Project, world.p_root.id)
        await record_verdict(
            session,
            project_id=project.id,
            commit_sha=_sha("real"),
            status_name=await status_name_for(session, project),
            checks=[result],
            overall="pass",
            target_state="failure",
        )
        await session.commit()
    body = await _get(client, world.super_admin, group_id=world.root.id)
    assert _by_type(body["totals"])["sast"] == (1, 1, 1, 1)
