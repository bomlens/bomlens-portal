# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The findings list by stored priority (stage 3, unit 3-07) on real Postgres.

Every finding is made by the real ingest path from the recorded tool outputs
of ``tests/fixtures/sarif`` (hardening rule 3), every priority by the real
recompute of unit 3-06, and every assertion goes through the real routes.

Project ``main`` of group ``team`` (below group ``root``), in arrival order:
grype by-cve (``sca``), semgrep and its line shift (``sast``, two fixed),
gitleaks after squash (``secret_detection``), zap on a pull request
(``dast``, status null), checkov (``iac``). Many findings share a key and
the run that first saw them, so the order rests on the last tie-breaks. Two
findings then lose their stored value, as a finding does that arrived after
the last computation: they sort after every finding with a value.

Services: ``edge`` (internet, production) and ``batch`` (internal,
non-production) are owned by ``team``; ``hidden`` is owned by ``root``,
which the developer is not a member of. All three hold the project.

What it pins:

* ``sort=priority`` pages in the documented order with no gap and no repeat
  at every page size, across the boundary to the unkeyed findings, while no
  computation runs; a computation between two pages keeps the cursor
  usable (the order may move, which the documentation says);
* a cursor that is malformed, of another sort or of another project is the
  one 422 body;
* the tier and reason filters keep exactly the matching findings;
* each item carries the stored fields, and the tiers of the services the
  caller can see, never ``hidden``;
* the list runs the same number of statements at every page size, and the
  page statement can walk ``ix_security_findings_open_priority``;
* with ``PRIORITY_STORAGE_ENABLED`` off ``sort=priority`` is answered as an
  unknown value, the filters are ignored as unknown parameters, and no item
  carries the new fields; the API document follows the switch.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import json
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from api.v1.security_findings import router
from core.db import sync_session_scope
from core.security import CurrentUser, hash_password
from models import SecurityFinding, User
from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_vocab import (
    PRIORITY_REASON_CODES,
    PRIORITY_RULES,
    PRIORITY_TIER_VALUES,
)
from schemas.security_finding_read import PRIORITY_ITEM_FIELDS, SecurityFindingItem
from services import finding_priority_store as store
from services import security_finding_read_service as reads
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_organization, make_project, make_team, make_user
from tests._search_explain import explain_nth_statement, index_names_in_plan
from tests._security_check_ingest import findings_of, ingest_run, seed_upload
from tests._security_check_upload import build_app, jwt_for
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

F = SecurityFinding
T0 = datetime.now(tz=UTC).replace(microsecond=0) - timedelta(days=10)
PR = ("pull_request_trigger",)
PRIORITY_COLUMNS = (
    "priority_tier",
    "priority_key",
    "priority_reasons",
    "priority_model",
    "priority_computed_at",
)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def switches_on(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))


# ---------------------------------------------------------------------------
# The data set
# ---------------------------------------------------------------------------


@dataclass
class World:
    project_id: uuid.UUID
    other_project_id: uuid.UUID
    moving_project_id: uuid.UUID
    team_id: uuid.UUID
    developer: User
    unkeyed: list[uuid.UUID]
    services: dict[str, uuid.UUID]


@functools.cache
def _one_password_hash() -> str:
    return hash_password("Sup3rSecret!nobody-signs-in-here")


def _read(name: str) -> bytes:
    return (fx.FIXTURES / name).read_bytes()


def _upload(
    project_id: uuid.UUID, data: bytes, *, gate: str, hours: float, pr: bool = False
) -> None:
    run_id = seed_upload(
        project_id,
        data,
        check_type=gate,
        reasons=PR if pr else (),
        received_at=T0 + timedelta(hours=hours),
        ref="pr-7" if pr else "main",
        trigger="pull_request" if pr else "push",
    )
    assert ingest_run(run_id)["status"] == "completed"


async def _people_projects_services() -> dict[str, Any]:
    from core.config import database_url
    from services import service_catalog as catalog

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    root_user = CurrentUser(
        id=uuid.uuid4(), email="root@example.com", role="super_admin", is_superuser=True
    )
    try:
        async with factory() as session:
            # The links below are fixtures: they must apply, not wait for approval.
            org = await make_organization(session, policy_change_approval="off")
            root = await make_team(session, organization=org)
            team = await make_team(session, organization=org, parent=root)
            project = await make_project(session, team=team)
            other = await make_project(session, team=team)
            moving = await make_project(session, team=team)
            developer = await make_user(session, full_name="Person developer")
            await make_membership(session, user=developer, team=team, role="developer")
            services: dict[str, uuid.UUID] = {}
            for name, owner, exposure, environment in (
                ("edge", team, "internet", "production"),
                ("batch", team, "internal", "non_production"),
                ("hidden", root, "internal", "production"),
            ):
                view = await catalog.create_service(
                    session,
                    root_user,
                    owner_group_id=owner.id,
                    name=f"{name}-{uuid.uuid4().hex[:6]}",
                    owner_team=None,
                    exposure=exposure,
                    environment=environment,
                    data_classification="unknown",
                )
                services[name] = view.service.id
                await catalog.link_project(session, root_user, view.service.id, project.id)
            return {
                "project": project.id,
                "other": other.id,
                "moving": moving.id,
                "team": team.id,
                "developer": developer,
                "services": services,
            }
    finally:
        await engine.dispose()


def _recompute_all(project_id: uuid.UUID) -> None:
    summary = store.recompute_pairs(
        [(project_id, gate) for gate in CHECK_TYPE_VALUES], cause="test"
    )
    assert summary.failed == 0 and summary.busy == 0, summary


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[World]:
    root = tmp_path_factory.mktemp("priority-list")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("WORKSPACE_HOST_PATH", str(root / "workspace"))
        patch.setenv("SECURITY_CHECK_STORAGE_PATH", str(root / "security-checks"))
        patch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
        patch.setenv("SERVICES_ENABLED", "true")
        patch.delenv("PRIORITY_STORAGE_ENABLED", raising=False)
        patch.setattr("tests._helpers.hash_password", lambda _plain: _one_password_hash())
        made = asyncio.run(_people_projects_services())
        pid = made["project"]
        _upload(pid, _read(fx.GRYPE_CVE), gate="sca", hours=0)
        _upload(pid, _read(fx.SEMGREP), gate="sast", hours=1)
        _upload(pid, _read(fx.SEMGREP_SHIFT), gate="sast", hours=2)
        _upload(pid, _read(fx.GITLEAKS_SQUASH), gate="secret_detection", hours=3)
        _upload(pid, _read(fx.ZAP), gate="dast", hours=4, pr=True)
        _upload(pid, _read(fx.CHECKOV), gate="iac", hours=5)
        _upload(made["other"], _read(fx.SEMGREP), gate="sast", hours=0)
        _upload(made["moving"], _read(fx.SEMGREP), gate="sast", hours=0)
        _upload(made["moving"], _read(fx.CHECKOV), gate="iac", hours=1)
        patch.setenv("PRIORITY_STORAGE_ENABLED", "true")
        for project_id in (pid, made["other"], made["moving"]):
            _recompute_all(project_id)
        # Two findings without a stored value, as if they arrived after the
        # last computation: one ``new`` sast finding and one iac finding.
        rows = findings_of(pid)
        unkeyed = [
            next(r.id for r in rows if r.check_type == "sast" and r.status == "new"),
            next(r.id for r in rows if r.check_type == "iac"),
        ]
        with sync_session_scope() as s:
            s.execute(
                sa.update(F).where(F.id.in_(unkeyed)).values(**dict.fromkeys(PRIORITY_COLUMNS))
            )
            s.commit()
    yield World(
        project_id=pid,
        other_project_id=made["other"],
        moving_project_id=made["moving"],
        team_id=made["team"],
        developer=made["developer"],
        unkeyed=unkeyed,
        services=made["services"],
    )


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    app = build_app()
    app.include_router(router)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as instance:
        yield instance
    engine = getattr(app.state, "engine", None)
    if engine is not None:
        await engine.dispose()


def url(project_id: uuid.UUID) -> str:
    return f"/v1/projects/{project_id}/findings"


async def get(
    client: AsyncClient, world: World, params: Any = None, *, project: Any = None
) -> Response:
    return await client.get(
        url(project or world.project_id),
        params=params,
        headers={"authorization": f"Bearer {jwt_for(world.developer)}"},
    )


async def walk(
    client: AsyncClient,
    world: World,
    params: list[tuple[str, str]],
    *,
    limit: int,
    project: uuid.UUID | None = None,
) -> list[dict[str, Any]]:
    """Every item, page by page, checking each page's size."""
    items: list[dict[str, Any]] = []
    cursor: str | None = None
    for _page in range(500):
        query = [*params, ("limit", str(limit))]
        if cursor:
            query.append(("cursor", cursor))
        response = await get(client, world, query, project=project)
        assert response.status_code == 200, response.text
        body = response.json()
        page = body["items"]
        cursor = body["next_cursor"]
        assert len(page) == limit if cursor else len(page) <= limit
        items += page
        if cursor is None:
            return items
    raise AssertionError("the cursor never reached the end: a page repeats")


def _rows(project_id: uuid.UUID) -> dict[uuid.UUID, SecurityFinding]:
    with sync_session_scope() as s:
        rows = s.execute(select(F).where(F.project_id == project_id)).scalars().all()
        for row in rows:
            s.expunge(row)
        return {row.id: row for row in rows}


def _documented_order(rows: list[SecurityFinding]) -> list[uuid.UUID]:
    """The order the reference documents, written out independently: the
    stored key ascending with the unkeyed findings last, then first seen,
    then id (a UUID compares as its bytes in PostgreSQL and in Python)."""
    return [
        r.id
        for r in sorted(
            rows,
            key=lambda r: (r.priority_key is None, r.priority_key or 0, r.first_seen_at, r.id),
        )
    ]


async def _listed(client: AsyncClient, world: World) -> list[SecurityFinding]:
    """The findings the default list shows (the severity order's set)."""
    ids = [uuid.UUID(i["id"]) for i in await walk(client, world, [], limit=100)]
    rows = _rows(world.project_id)
    return [rows[i] for i in ids]


# ---------------------------------------------------------------------------
# The data set has what the tests rely on
# ---------------------------------------------------------------------------


async def test_the_data_set_has_ties_and_unkeyed_findings(
    client: AsyncClient, world: World
) -> None:
    listed = await _listed(client, world)
    keyed = [r for r in listed if r.priority_key is not None]
    keys = [r.priority_key for r in keyed]
    pairs = [(r.priority_key, r.first_seen_at) for r in keyed]
    assert len(set(keys)) < len(keys), "no two findings share a key"
    assert len(set(pairs)) < len(pairs), "no two findings share a key and a first sighting"
    assert {r.id for r in listed if r.priority_key is None} == set(world.unkeyed)
    assert {r.status for r in listed} >= {"new", "fixed", None}
    assert len({r.priority_tier for r in keyed}) >= 2


# ---------------------------------------------------------------------------
# Order and cursor
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("limit", [1, 2, 3, 7, 100])
async def test_pages_follow_the_documented_order_without_gaps_or_repeats(
    client: AsyncClient, world: World, limit: int
) -> None:
    listed = await _listed(client, world)
    walked = [
        uuid.UUID(i["id"]) for i in await walk(client, world, [("sort", "priority")], limit=limit)
    ]
    assert len(walked) == len(set(walked)), "a finding repeats"
    assert set(walked) == {r.id for r in listed}, "a finding is missing or extra"
    assert walked == _documented_order(listed)
    assert walked[-len(world.unkeyed) :] == [i for i in walked if i in set(world.unkeyed)]


async def test_the_open_filter_pages_in_order_too(client: AsyncClient, world: World) -> None:
    open_ = [("status", "new"), ("status", "analyzing"), ("status", "exploitable")]
    walked = [
        uuid.UUID(i["id"])
        for i in await walk(client, world, [("sort", "priority"), *open_], limit=2)
    ]
    rows = _rows(world.project_id)
    expected = [
        i
        for i in _documented_order(await _listed(client, world))
        if rows[i].status in ("new", "analyzing", "exploitable")
    ]
    assert walked == expected and walked


async def test_a_computation_between_pages_keeps_the_cursor_usable(
    client: AsyncClient, world: World
) -> None:
    """Not a promise of order (the reference says a finding may then show
    twice or not at all): the next page answers, and no page repeats a
    finding within itself."""
    pid = world.moving_project_id
    first = await get(client, world, [("sort", "priority"), ("limit", "3")], project=pid)
    assert first.status_code == 200
    cursor = first.json()["next_cursor"]
    assert cursor is not None
    # Every stored value moves: drop them all and compute again.
    with sync_session_scope() as s:
        s.execute(sa.update(F).where(F.project_id == pid).values(**dict.fromkeys(PRIORITY_COLUMNS)))
        s.commit()
    after_clear = await get(
        client, world, [("sort", "priority"), ("limit", "3"), ("cursor", cursor)], project=pid
    )
    assert after_clear.status_code == 200, after_clear.text
    _recompute_all(pid)
    after = await get(
        client, world, [("sort", "priority"), ("limit", "3"), ("cursor", cursor)], project=pid
    )
    assert after.status_code == 200, after.text
    ids = [i["id"] for i in after.json()["items"]]
    assert len(ids) == len(set(ids))


def _cursor(parts: list[Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(parts).encode()).decode().rstrip("=")


async def test_a_cursor_this_list_did_not_give_is_422_with_one_body(
    client: AsyncClient, world: World
) -> None:
    own = (await get(client, world, [("sort", "priority"), ("limit", "1")])).json()["next_cursor"]
    other = (
        await get(
            client, world, [("sort", "priority"), ("limit", "1")], project=world.other_project_id
        )
    ).json()["next_cursor"]
    severity = (await get(client, world, [("limit", "1")])).json()["next_cursor"]
    parts = json.loads(base64.urlsafe_b64decode(own + "=" * (-len(own) % 4)))
    tampered = {
        "malformed": "bm9wZQ",
        "other project": other,
        "other sort": severity,
        "forged key": _cursor([*parts[:2], "1", *parts[3:]]),
        "forged project": _cursor([parts[0], str(uuid.uuid4()), *parts[2:]]),
    }
    bodies = {}
    for name, cursor in tampered.items():
        response = await get(client, world, [("sort", "priority"), ("cursor", cursor)])
        assert response.status_code == 422, (name, response.text)
        assert response.headers["content-type"].startswith("application/problem+json")
        bodies[name] = response.json()
    assert len({json.dumps(b, sort_keys=True) for b in bodies.values()}) == 1, bodies
    body = next(iter(bodies.values()))
    assert body["title"] == "Invalid Cursor"
    assert str(world.other_project_id) not in json.dumps(body)
    # A priority cursor on the severity order is refused the same way.
    response = await get(client, world, [("sort", "severity"), ("cursor", own)])
    assert response.status_code == 422 and response.json()["title"] == "Invalid Cursor"
    # The control: the list's own cursor is accepted.
    assert (await get(client, world, [("sort", "priority"), ("cursor", own)])).status_code == 200


# ---------------------------------------------------------------------------
# Filters
# ---------------------------------------------------------------------------


async def test_the_tier_filter_keeps_exactly_those_tiers(client: AsyncClient, world: World) -> None:
    listed = await _listed(client, world)
    tiers = sorted({r.priority_tier for r in listed if r.priority_tier})
    for chosen in ([tiers[0]], tiers[:2]):
        params = [("sort", "priority"), *(("priority_tier", t) for t in chosen)]
        got = [uuid.UUID(i["id"]) for i in await walk(client, world, params, limit=2)]
        assert got == [
            i
            for i in _documented_order(listed)
            if _rows(world.project_id)[i].priority_tier in chosen
        ]
        assert got


async def test_the_reason_filter_keeps_findings_with_any_of_them(
    client: AsyncClient, world: World
) -> None:
    listed = await _listed(client, world)
    for chosen in (["secret"], ["fix_unknown", "secret"]):
        params = [*(("priority_reason", c) for c in chosen)]
        got = {uuid.UUID(i["id"]) for i in await walk(client, world, params, limit=100)}
        expected = {r.id for r in listed if set(r.priority_reasons or ()) & set(chosen)}
        assert got == expected and got
    both = [("priority_reason", "fix_unknown"), ("priority_tier", "low")]
    got = {uuid.UUID(i["id"]) for i in await walk(client, world, both, limit=100)}
    assert got == {
        r.id
        for r in listed
        if r.priority_tier == "low" and "fix_unknown" in (r.priority_reasons or ())
    }


@pytest.mark.parametrize(
    ("name", "value"), [("priority_tier", "critical"), ("priority_reason", "kev_listed")]
)
async def test_a_filter_value_outside_its_list_is_422(
    client: AsyncClient, world: World, name: str, value: str
) -> None:
    response = await get(
        client, world, [(name, "low" if name == "priority_tier" else "kev"), (name, value)]
    )
    assert response.status_code == 422
    [error] = response.json()["errors"]
    assert (error["type"], error["loc"]) == ("literal_error", ["query", name, 1])


_P1_REASONS = tuple(code for code, _effect, _argument in PRIORITY_RULES)


@pytest.mark.parametrize(
    ("name", "values", "deployments"),
    [
        ("priority_tier", PRIORITY_TIER_VALUES, None),
        ("priority_reason", _P1_REASONS, None),
        # Unit 3-14: model p2's extra code raises the cap by one.
        ("priority_reason", PRIORITY_REASON_CODES, "true"),
    ],
)
async def test_a_filter_repeated_past_its_list_is_422(
    client: AsyncClient,
    world: World,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    values: tuple[str, ...],
    deployments: str | None,
) -> None:
    """One repeat per value of the closed list in force is the cap: every
    value at once still answers, one more is refused as ``max_length``
    refuses."""
    if deployments is None:
        monkeypatch.delenv("DEPLOYMENT_RECORDS_ENABLED", raising=False)
    else:
        monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", deployments)
    every = [(name, v) for v in values]
    assert (await get(client, world, every)).status_code == 200
    response = await get(client, world, [*every, (name, values[0])])
    assert response.status_code == 422
    [error] = response.json()["errors"]
    assert (error["type"], error["loc"]) == ("too_long", ["query", name])


# ---------------------------------------------------------------------------
# Item fields and service tiers
# ---------------------------------------------------------------------------


async def test_each_item_carries_the_stored_priority(client: AsyncClient, world: World) -> None:
    rows = _rows(world.project_id)
    for item in await walk(client, world, [("sort", "priority")], limit=100):
        row = rows[uuid.UUID(item["id"])]
        assert item["priority_tier"] == row.priority_tier
        assert item["priority_reasons"] == (
            list(row.priority_reasons) if row.priority_reasons is not None else None
        )
        assert item["priority_model"] == row.priority_model
        stamp = item["priority_computed_at"]
        assert (datetime.fromisoformat(stamp) if stamp else None) == row.priority_computed_at


async def test_service_tiers_name_only_the_services_the_caller_can_see(
    client: AsyncClient, world: World
) -> None:
    items = await walk(client, world, [("sort", "priority")], limit=100)
    hidden = str(world.services["hidden"])
    assert hidden not in json.dumps(items)
    names = {s["service_id"] for i in items for s in i["service_priorities"] or []}
    assert names == {str(world.services["edge"]), str(world.services["batch"])}
    for item in items:
        if uuid.UUID(item["id"]) in world.unkeyed:
            assert item["service_priorities"] is None
            continue
        by_id = {s["service_id"]: s for s in item["service_priorities"]}
        edge, batch = by_id[str(world.services["edge"])], by_id[str(world.services["batch"])]
        assert (edge["exposure"], edge["environment"]) == ("internet", "production")
        assert "exposure_unknown" not in edge["priority_reasons"]
        assert "internet_exposed" in edge["priority_reasons"]
        assert not {"internet_exposed", "production", "exposure_unknown"} & set(
            batch["priority_reasons"]
        )
        # A declared context is not more urgent than the unknown one (p1).
        order = ("urgent", "high", "medium", "low")
        assert order.index(edge["priority_tier"]) == order.index(item["priority_tier"])
        assert order.index(batch["priority_tier"]) >= order.index(item["priority_tier"])


async def test_a_high_sast_finding_is_one_tier_lower_for_an_internal_service(
    client: AsyncClient, world: World
) -> None:
    """Pinned by value: base ``medium`` plus the unknown context is the
    stored ``high``; the internal, non-production service has no raise."""
    items = await walk(client, world, [("check_type", "sast"), ("severity", "high")], limit=100)
    keyed = [i for i in items if i["priority_tier"] is not None]
    assert keyed
    for item in keyed:
        assert item["priority_tier"] == "high"
        batch = {s["service_id"]: s for s in item["service_priorities"]}[
            str(world.services["batch"])
        ]
        assert (batch["priority_tier"], batch["priority_reasons"]) == ("medium", [])


async def test_the_detail_carries_the_same_fields(client: AsyncClient, world: World) -> None:
    [first] = (await get(client, world, [("sort", "priority"), ("limit", "1")])).json()["items"]
    response = await client.get(
        f"{url(world.project_id)}/{first['id']}",
        headers={"authorization": f"Bearer {jwt_for(world.developer)}"},
    )
    assert response.status_code == 200
    detail = response.json()
    assert {n: detail[n] for n in PRIORITY_ITEM_FIELDS} == {
        n: first[n] for n in PRIORITY_ITEM_FIELDS
    }


async def test_with_services_off_no_service_is_named(
    client: AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "false")
    items = await walk(client, world, [("sort", "priority")], limit=100)
    assert {json.dumps(i["service_priorities"]) for i in items} == {"[]", "null"}


# ---------------------------------------------------------------------------
# Statements and the index
# ---------------------------------------------------------------------------


async def _counted(client: AsyncClient, world: World, params: Any) -> int:
    await get(client, world, params)  # the app's engine exists after its first request
    engine = client._transport.app.state.engine  # type: ignore[attr-defined]
    seen: list[str] = []

    def record(conn: Any, cursor: Any, statement: str, *_rest: Any) -> None:
        seen.append(statement)

    event.listen(engine.sync_engine, "before_cursor_execute", record)
    try:
        response = await get(client, world, params)
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", record)
    assert response.status_code == 200, response.text
    return len(seen)


async def test_the_priority_list_runs_a_fixed_number_of_statements(
    client: AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    counts = {
        size: await _counted(client, world, [("sort", "priority"), ("limit", str(size))])
        for size in (1, 5, 100)
    }
    filtered = await _counted(
        client,
        world,
        [
            ("sort", "priority"),
            ("priority_tier", "high"),
            ("priority_reason", "secret"),
            ("limit", "1"),
        ],
    )
    severity = await _counted(client, world, [("limit", "1")])
    assert set(counts.values()) == {counts[1]}, counts
    assert filtered == counts[1]
    assert severity == counts[1]
    # Seven as before the switch (the authorization, the findings, the
    # baseline keys, the baseline sources), plus the caller's visible
    # services of the project and the check of their links.
    assert counts[1] == 9, counts
    monkeypatch.setenv("SERVICES_ENABLED", "false")
    assert await _counted(client, world, [("sort", "priority"), ("limit", "100")]) == 7
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    assert await _counted(client, world, [("limit", "100")]) == 7


def _ordered_index_reads(node: dict[str, Any], index: str) -> bool:
    if node.get("Node Type") == "Limit" and any(
        child.get("Node Type") in ("Index Scan", "Index Only Scan")
        and child.get("Index Name") == index
        and child.get("Parent Relationship") == "Outer"
        for child in node.get("Plans", [])
    ):
        return True
    return any(_ordered_index_reads(child, index) for child in node.get("Plans", []))


async def test_the_page_statement_can_walk_the_open_priority_index(world: World) -> None:
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    try:
        async with async_sessionmaker(engine, class_=AsyncSession)() as session:
            await session.execute(sa.text("SET LOCAL enable_seqscan = off"))
            actor = CurrentUser(
                id=uuid.uuid4(), email="r@example.com", role="super_admin", is_superuser=True
            )
            filters = reads.FindingFilters(statuses=["new", "analyzing", "exploitable"])

            async def call() -> Any:
                return await reads.list_findings(
                    session, actor, world.project_id, filters=filters, sort="priority", limit=5
                )

            # gate_sources first, then the page.
            page, plan, sql = await explain_nth_statement(session, call, index=1)
            assert "priority_page" in sql
            assert "ix_security_findings_open_priority" in index_names_in_plan(plan["Plan"]), plan
            # Read in index order: a Limit straight over the index scan, no
            # Sort between them.
            assert _ordered_index_reads(plan["Plan"], "ix_security_findings_open_priority"), plan
            assert page.items
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# Switched off: as before the switch
# ---------------------------------------------------------------------------


async def test_switched_off_sort_priority_is_answered_as_an_unknown_value(
    client: AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    priority = await get(client, world, [("sort", "priority")])
    bogus = await get(client, world, [("sort", "bogus")])
    assert priority.status_code == bogus.status_code == 422
    assert priority.headers["content-type"] == bogus.headers["content-type"]
    assert priority.content == bogus.content
    # With another invalid parameter, both are listed, as for an unknown value.
    both = await get(client, world, [("sort", "priority"), ("limit", "0")])
    both_bogus = await get(client, world, [("sort", "bogus"), ("limit", "0")])
    assert both.content == both_bogus.content
    assert len(both.json()["errors"]) == 2
    # The control: switched on, the same request answers.
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    assert (await get(client, world, [("sort", "priority")])).status_code == 200


async def test_switched_off_the_filters_are_ignored_and_the_fields_absent(
    client: AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    plain = await get(client, world, [("limit", "100")])
    with_filters = await get(
        client,
        world,
        [("limit", "100"), ("priority_tier", "urgent"), ("priority_reason", "not-a-code")],
    )
    # Past the cap of the switched-on parameters: still an unknown parameter.
    repeated = await get(
        client,
        world,
        [
            ("limit", "100"),
            *[("priority_tier", "urgent")] * (len(PRIORITY_TIER_VALUES) + 1),
            *[("priority_reason", "kev")] * (len(PRIORITY_REASON_CODES) + 1),
        ],
    )
    assert repeated.content == plain.content
    assert plain.status_code == with_filters.status_code == 200
    assert plain.content == with_filters.content
    body = plain.json()
    assert body["items"]
    before = set(SecurityFindingItem.model_fields) - set(PRIORITY_ITEM_FIELDS)
    for item in body["items"]:
        assert set(item) == before
    # Rendered as FastAPI renders any model answer: compact JSON.
    assert plain.content == json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
    detail = await client.get(
        f"{url(world.project_id)}/{body['items'][0]['id']}",
        headers={"authorization": f"Bearer {jwt_for(world.developer)}"},
    )
    assert detail.status_code == 200
    assert not set(PRIORITY_ITEM_FIELDS) & set(detail.json())
    # The control: switched on, the filter narrows and the fields are there.
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    narrowed = await get(client, world, [("limit", "100"), ("priority_tier", "urgent")])
    assert len(narrowed.json()["items"]) < len(body["items"])
    assert set(narrowed.json()["items"][0] if narrowed.json()["items"] else before) >= before


async def test_switched_off_a_write_answers_without_the_fields(
    client: AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The writes answer with the detail model: the switch reaches them too."""
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    target = next(
        r for r in _rows(world.project_id).values() if r.check_type == "sast" and r.status == "new"
    )
    response = await client.patch(
        f"{url(world.project_id)}/{target.id}/assignment",
        json={"assignee_user_id": str(world.developer.id)},
        headers={"authorization": f"Bearer {jwt_for(world.developer)}"},
    )
    assert response.status_code == 200, response.text
    assert "id" in response.json()
    assert not set(PRIORITY_ITEM_FIELDS) & set(response.json())


async def test_the_api_document_follows_the_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    from main import app

    def shape() -> tuple[list[str], list[str], str, bool, bool, bool]:
        spec = app.openapi()
        operation = spec["paths"]["/v1/projects/{project_id}/findings"]["get"]
        names = [p["name"] for p in operation["parameters"]]
        [sort] = [p for p in operation["parameters"] if p["name"] == "sort"]
        schemas = spec["components"]["schemas"]
        return (
            [n for n in names if n.startswith("priority_")],
            sort["schema"]["enum"],
            sort["description"],
            "priority_tier" in schemas["SecurityFindingItem"]["properties"],
            "priority_tier" in schemas["VulnerabilityListItem"]["properties"],
            "ServicePriority" in schemas,
        )

    before: tuple[list[str], list[str], str, bool, bool, bool] = (
        [],
        ["severity", "last_seen", "first_seen"],
        "`severity` (worst first, then most recently seen), `last_seen` or "
        "`first_seen`, newest first.",
        False,
        False,
        False,
    )
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    assert shape() == before
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    on = shape()
    assert on[0] == ["priority_tier", "priority_reason"]
    assert on[1] == ["severity", "last_seen", "first_seen", "priority"]
    assert on[2].startswith(before[2]) and "`priority`" in on[2]
    assert on[3:] == (True, True, True)
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    assert shape() == before
