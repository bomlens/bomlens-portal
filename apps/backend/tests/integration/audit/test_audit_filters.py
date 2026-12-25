# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Audit filters against the rows the portal really writes.

``target_table`` covers the renamed ``groups`` table and ``security_findings``,
``request_id`` and ``target_id`` narrow exactly, every query string the admin
guide prints returns rows, and none of the new filters widens what a caller
may see or changes which refusal comes first.
"""

from __future__ import annotations

import csv
import io
import re
import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from core.security import create_access_token
from models import AuditLog, User
from services.vulnerability_service import update_vulnerability_status
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_organization, make_team, make_user
from tests.integration._sca_verdict_world import World
from tests.integration.test_sca_verdict_writes import REASON, Pair

pytestmark = pytest.mark.integration

PATHS = ("/v1/admin/audit", "/v1/admin/audit/export.csv", "/v1/audit")
DOCS = Path(__file__).resolve().parents[5] / "docs-site"
GUIDES = (
    DOCS / "docs/admin-guide/audit-log.md",
    DOCS / "i18n/ko/docusaurus-plugin-content-docs/current/admin-guide/audit-log.md",
)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


def _bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


async def _super_admin(db_factory: async_sessionmaker[Any]) -> dict[str, str]:
    async with db_factory() as s:
        return _bearer(await make_user(s, is_superuser=True))


async def _seed(db_factory: async_sessionmaker[Any], **fields: Any) -> uuid.UUID:
    row = {"target_table": "projects", "action": "update", "target_id": str(uuid.uuid4())}
    row.update(fields)
    async with db_factory() as s:
        entry = AuditLog(**row)
        s.add(entry)
        await s.commit()
        return entry.id


async def _items(client: AsyncClient, headers: dict[str, str], **params: str) -> list[Any]:
    res = await client.get(
        "/v1/admin/audit", params={**params, "page_size": "200"}, headers=headers
    )
    assert res.status_code == 200, res.text
    return list(res.json()["items"])


@pytest.mark.parametrize("asked", ["groups", "teams"])
async def test_a_created_group_is_found_under_both_names(
    client: AsyncClient, db_factory: async_sessionmaker[Any], asked: str
) -> None:
    admin = await _super_admin(db_factory)
    async with db_factory() as s:
        org = await make_organization(s)
    slug = f"audit-filter-{uuid.uuid4().hex[:8]}"
    created = await client.post(
        "/v1/admin/teams",
        json={"name": slug, "slug": slug, "organization_id": str(org.id)},
        headers=admin,
    )
    assert created.status_code == 201, created.text
    group_id = created.json()["id"]
    old = await _seed(db_factory, target_table="teams", action="create", target_id=group_id)

    items = await _items(client, admin, target_table=asked, target_id=group_id)

    assert {i["target_table"] for i in items} == {"groups", "teams"}
    assert str(old) in {i["id"] for i in items}


async def test_a_finding_verdict_change_is_found(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    world: World,
) -> None:
    pair = Pair(world)
    async with db_factory() as s:
        await update_vulnerability_status(
            s,
            finding_id=pair.vid(pair.tracked),
            actor=world.actor,
            target_status="analyzing",
            justification=REASON,
        )
    admin = await _super_admin(db_factory)

    items = await _items(
        client,
        admin,
        target_table="security_findings",
        action="update",
        target_id=str(pair.fid(pair.tracked)),
    )

    assert [i["diff"]["verdict_status"] for i in items if "verdict_status" in i["diff"]] == [
        "analyzing"
    ]


async def test_request_id_returns_every_row_of_one_request(
    client: AsyncClient, db_factory: async_sessionmaker[Any]
) -> None:
    admin = await _super_admin(db_factory)
    async with db_factory() as s:
        team = await make_team(s, organization=await make_organization(s))
    request_id = f"trace-{uuid.uuid4().hex}"
    created = await client.post(
        "/v1/admin/users",
        json={"email": f"trace-{uuid.uuid4().hex[:8]}@example.com", "team_id": str(team.id)},
        headers={**admin, "X-Request-ID": request_id},
    )
    assert created.status_code == 201, created.text
    # A neighbouring request id that a substring match would also return.
    other = await _seed(db_factory, request_id=f"{request_id}x")

    items = await _items(client, admin, request_id=request_id)

    assert {"users", "memberships"} <= {i["target_table"] for i in items}
    assert {i["request_id"] for i in items} == {request_id}
    assert str(other) not in {i["id"] for i in items}


async def test_target_id_matches_exactly_and_only_in_its_table(
    client: AsyncClient, db_factory: async_sessionmaker[Any]
) -> None:
    admin = await _super_admin(db_factory)
    target = uuid.uuid4().hex
    wanted = await _seed(db_factory, target_id=target)
    await _seed(db_factory, target_id=f"{target}0")
    await _seed(db_factory, target_id=target, target_table="scans")

    items = await _items(client, admin, target_table="projects", target_id=target)

    assert [i["id"] for i in items] == [str(wanted)]


async def test_the_csv_export_applies_the_new_filters(
    client: AsyncClient, db_factory: async_sessionmaker[Any]
) -> None:
    admin = await _super_admin(db_factory)
    request_id, target = f"csv-{uuid.uuid4().hex}", uuid.uuid4().hex
    await _seed(db_factory, request_id=request_id, target_id=target)
    await _seed(db_factory, request_id=request_id)
    await _seed(db_factory, target_id=target)

    res = await client.get(
        "/v1/admin/audit/export.csv",
        params={"request_id": request_id, "target_table": "projects", "target_id": target},
        headers=admin,
    )

    assert res.status_code == 200, res.text
    assert len(res.text.strip().splitlines()) == 2, res.text  # header + one row


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize(
    ("params", "field"),
    [
        ({"target_id": "abc"}, "target_id"),
        ({"request_id": "x" * 65}, "request_id"),
        ({"target_table": "projects", "target_id": "x" * 65}, "target_id"),
        ({"request_id": "a\nb"}, "request_id"),
        ({"target_table": "projects", "target_id": "a\x00b"}, "target_id"),
        ({"request_id": "   "}, "request_id"),
        ({"target_table": "projects", "target_id": "\t "}, "target_id"),
        ({"target_table": "no_such_table"}, "target_table"),
        ({"action": "a\nb"}, "action"),
        ({"q": "a\nb"}, "q"),
    ],
    ids=[
        "lone_target_id",
        "long_request",
        "long_target",
        "newline",
        "nul",
        "blank_request",
        "blank_target",
        "unknown_table",
        "action_newline",
        "q_newline",
    ],
)
async def test_refused_values_are_422_problems(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    path: str,
    params: dict[str, str],
    field: str,
) -> None:
    res = await client.get(path, params=params, headers=await _super_admin(db_factory))

    assert res.status_code == 422, res.text
    assert res.headers["content-type"].startswith("application/problem+json")
    errors = res.json()["errors"]
    assert [e["loc"] for e in errors] == [["query", field]]
    # No pydantic documentation address (it carries the library version).
    assert "pydantic.dev" not in res.text


@pytest.mark.parametrize("path", PATHS)
async def test_an_empty_id_is_no_filter(
    client: AsyncClient, db_factory: async_sessionmaker[Any], path: str
) -> None:
    res = await client.get(
        path,
        # A window no row falls in: the export caps its size, and the shared
        # database holds whatever earlier tests recorded.
        params={"request_id": "", "target_id": "", "from": "2999-01-01T00:00:00Z"},
        headers=await _super_admin(db_factory),
    )

    assert res.status_code == 200, res.text


_REFUSED = [
    {"target_id": "abc"},
    {"request_id": "x" * 65},
    {"request_id": "a\nb"},
    {"target_table": "no_such_table"},
]
_REFUSED_IDS = ["lone_target_id", "long_request", "control_char", "unknown_table"]


@pytest.mark.parametrize("params", _REFUSED, ids=_REFUSED_IDS)
@pytest.mark.parametrize(
    ("role", "path", "refusal"),
    [
        ("group_admin", "/v1/admin/audit", 404),
        ("group_admin", "/v1/admin/audit/export.csv", 404),
        ("developer", "/v1/admin/audit", 404),
        ("developer", "/v1/admin/audit/export.csv", 404),
        ("developer", "/v1/audit", 403),
        (None, "/v1/admin/audit", 404),
        (None, "/v1/admin/audit/export.csv", 404),
        (None, "/v1/audit", 403),
    ],
)
async def test_the_permission_refusal_comes_before_validation(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    role: str | None,
    path: str,
    refusal: int,
    params: dict[str, str],
) -> None:
    async with db_factory() as s:
        team = await make_team(s, organization=await make_organization(s))
        user = await make_user(s)
        if role is not None:
            await make_membership(s, user=user, team=team, role=role)

    res = await client.get(path, params=params, headers=_bearer(user))

    assert res.status_code == refusal, res.text


@pytest.mark.parametrize("params", _REFUSED, ids=_REFUSED_IDS)
@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Bearer tos_abcdefgh_" + "s" * 32}],
    ids=["anonymous", "api_key_shaped"],
)
async def test_authentication_is_refused_before_validation(
    client: AsyncClient, headers: dict[str, str], path: str, params: dict[str, str]
) -> None:
    res = await client.get(path, params=params, headers=headers)

    assert res.status_code == 401, res.text


@pytest.mark.parametrize("owner", ["other_team", "no_team"])
@pytest.mark.parametrize(
    ("stored", "asked"),
    [
        ("projects", "projects"),
        ("api_keys", "api_keys"),
        ("groups", "groups"),
        ("groups", "teams"),
        ("teams", "teams"),
        ("teams", "groups"),
    ],
)
async def test_a_team_admin_learns_nothing_about_another_teams_rows(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    owner: str,
    stored: str,
    asked: str,
) -> None:
    async with db_factory() as s:
        org = await make_organization(s)
        mine = await make_team(s, organization=org)
        theirs = await make_team(s, organization=org)
        admin = await make_user(s)
        await make_membership(s, user=admin, team=mine, role="group_admin")
    request_id, target = f"other-{uuid.uuid4().hex}", uuid.uuid4().hex
    await _seed(
        db_factory,
        target_table=stored,
        team_id=theirs.id if owner == "other_team" else None,
        request_id=request_id,
        target_id=target,
    )
    own = await _seed(db_factory, target_table=stored, team_id=mine.id)
    headers = _bearer(admin)

    async def ask(**params: str) -> Any:
        res = await client.get("/v1/audit", params=params, headers=headers)
        assert res.status_code == 200, res.text
        return res.json()

    for existing, missing in [
        ({"request_id": request_id}, {"request_id": f"none-{uuid.uuid4().hex}"}),
        (
            {"target_table": asked, "target_id": target},
            {"target_table": asked, "target_id": uuid.uuid4().hex},
        ),
    ]:
        hidden = await ask(**existing)
        assert hidden["total"] == 0 and hidden["items"] == []
        assert hidden == await ask(**missing)
    # The same question does return the caller's own team's row, and nothing
    # else, so the zeros above are the scope and not a broken request.
    assert [i["id"] for i in (await ask(target_table=asked))["items"]] == [str(own)]


@pytest.mark.parametrize("asked", ["groups", "teams"])
async def test_the_export_and_the_team_search_read_both_group_names(
    client: AsyncClient, db_factory: async_sessionmaker[Any], asked: str
) -> None:
    async with db_factory() as s:
        team = await make_team(s, organization=await make_organization(s))
        admin = await make_user(s)
        await make_membership(s, user=admin, team=team, role="group_admin")
    target = uuid.uuid4().hex
    rows = {
        str(
            await _seed(db_factory, target_table=name, target_id=target, team_id=team.id)
        )
        for name in ("groups", "teams")
    }
    params = {"target_table": asked, "target_id": target}

    scoped = await client.get("/v1/audit", params=params, headers=_bearer(admin))
    export = await client.get(
        "/v1/admin/audit/export.csv",
        params=params,
        headers=await _super_admin(db_factory),
    )

    assert scoped.status_code == 200, scoped.text
    assert {i["id"] for i in scoped.json()["items"]} == rows
    assert export.status_code == 200, export.text
    exported = list(csv.DictReader(io.StringIO(export.text)))
    assert sorted(r["target_table"] for r in exported) == ["groups", "teams"]


# ---------------------------------------------------------------------------
# The guide's query strings
# ---------------------------------------------------------------------------


def _guide_queries(guide: Path) -> list[dict[str, str]]:
    """Every inline ``target_table=...`` / ``request_id=...`` query string."""
    found = []
    for code in re.findall(r"`((?:target_table|request_id)=[^`]+)`", guide.read_text("utf-8")):
        pairs = dict(parse_qsl(code))
        if pairs:
            found.append(pairs)
    return found


def test_both_guides_print_the_same_queries() -> None:
    english, korean = (_guide_queries(g) for g in GUIDES)
    key = lambda q: sorted(q.items())  # noqa: E731
    assert sorted(map(key, english)) == sorted(map(key, korean))
    tables = {q.get("target_table") for q in english}
    assert {"projects", "security_findings", "scans", "backups", "notifications"} <= tables
    assert any("request_id" in q for q in english)


@pytest.mark.parametrize("query", _guide_queries(GUIDES[0]), ids=lambda q: "&".join(q.values()))
async def test_every_query_in_the_guide_returns_the_matching_row(
    client: AsyncClient, db_factory: async_sessionmaker[Any], query: dict[str, str]
) -> None:
    admin = await _super_admin(db_factory)
    filled = {k: (uuid.uuid4().hex if v.startswith("<") else v) for k, v in query.items()}
    fields = {k: v for k, v in filled.items() if k != "action_match"}
    wanted = await _seed(db_factory, **fields)

    items = await _items(client, admin, **filled)

    assert str(wanted) in {i["id"] for i in items}

