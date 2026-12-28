# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``/v1/admin/report-downloads``: who reads it, filters, pages, and what is
left after a user, scan or team goes.

Other files share the database, so every assertion narrows the list to rows this
test made (by project, user, team, or a period nothing else writes into).
"""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy.dialects import postgresql

from core.config import database_url_sync
from core.security import create_access_token
from models import AuditLog, Project, ReportDownload, Scan, Team, User
from models.report_download import REPORT_TYPE_VALUES
from schemas.admin_report_downloads import AdminReportType
from services.admin_report_download_service import TYPE_PERIOD_DAYS, download_query
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
)
from tests.integration.test_anonymise_user_command import _approved_subject

pytestmark = pytest.mark.integration

URL = "/v1/admin/report-downloads"
CLIENT_IP = "203.0.113.77"
USER_AGENT = "am5b-secret-agent/1.0"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _factory(client: AsyncClient) -> Any:
    from core.db import _ensure_state

    app = client._transport.app  # type: ignore[attr-defined]
    return getattr(app.state, "session_factory", None) or _ensure_state(app)


def _bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


@dataclass
class World:
    team: Team
    admin: User
    developer: User
    group_admin: User
    project: Project
    scan: Scan


async def _world(client: AsyncClient) -> World:
    async with _factory(client)() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        admin = await make_user(session, is_superuser=True)
        developer = await make_user(session)
        await make_membership(session, user=developer, team=team, role="developer")
        group_admin = await make_user(session)
        await make_membership(session, user=group_admin, team=team, role="group_admin")
        project = await make_project(session, team=team)
        scan = await make_scan(session, project=project, status="succeeded")
        return World(
            team=team,
            admin=admin,
            developer=developer,
            group_admin=group_admin,
            project=project,
            scan=scan,
        )


def _add(world: World, *, at: datetime, **values: Any) -> str:
    row_id = uuid.uuid4()
    values.setdefault("project_id", world.project.id)
    values.setdefault("team_id", world.team.id)
    values.setdefault("user_id", world.developer.id)
    values.setdefault("scan_id", world.scan.id)
    values.setdefault("report_type", "sbom")
    values.setdefault("format", "cyclonedx-json")
    values.setdefault("size_bytes", 10)
    engine = sa.create_engine(database_url_sync())
    with engine.begin() as conn:
        conn.execute(
            sa.insert(ReportDownload).values(
                id=row_id,
                created_at=at,
                client_ip=CLIENT_IP,
                user_agent=USER_AGENT,
                **values,
            )
        )
    engine.dispose()
    return str(row_id)


async def _get(client: AsyncClient, world: World, **params: Any) -> dict[str, Any]:
    response = await client.get(URL, params=params, headers=_bearer(world.admin))
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def _ids(body: dict[str, Any]) -> list[str]:
    return [item["id"] for item in body["items"]]


def _cursor(instant: str) -> str:
    return base64.urlsafe_b64encode(f"{instant}|{uuid.uuid4()}".encode()).decode()


NOW = datetime.now(UTC).replace(microsecond=0)


# ---------------------------------------------------------------------------
# Who may read it
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "query",
    ["", "type=nope", "user_id=not-a-uuid", "from=0001-01-01T00:00:00%2B09:00", "cursor=x"],
)
async def test_only_a_super_admin_gets_past_the_gate(client: AsyncClient, query: str) -> None:
    """The refusal comes before the values are looked at."""
    world = await _world(client)
    url = f"{URL}?{query}" if query else URL

    assert (await client.get(url)).status_code == 401
    for user in (world.developer, world.group_admin):
        response = await client.get(url, headers=_bearer(user))
        assert response.status_code == 404, (user.email, response.text)


async def test_an_api_key_is_not_accepted(client: AsyncClient) -> None:
    world = await _world(client)
    issued = await client.post(
        "/v1/api-keys",
        json={"name": "am5b", "scope": "project", "project_id": str(world.project.id)},
        headers=_bearer(world.admin),
    )
    assert issued.status_code == 201, issued.text

    response = await client.get(
        URL, headers={"Authorization": f"Bearer {issued.json()['raw_key']}"}
    )

    assert response.status_code == 401, response.text


# ---------------------------------------------------------------------------
# What a row says
# ---------------------------------------------------------------------------


async def test_a_row_names_who_what_and_where_without_personal_request_data(
    client: AsyncClient,
) -> None:
    world = await _world(client)
    row_id = _add(world, at=NOW)

    body = await _get(client, world, project_id=str(world.project.id))

    assert body["has_more"] is False and body["next_cursor"] is None
    assert body["items"] == [
        {
            "id": row_id,
            "created_at": NOW.isoformat().replace("+00:00", "Z"),
            "user": {"id": str(world.developer.id), "email": world.developer.email},
            "project": {"id": str(world.project.id), "name": world.project.name},
            "team": {"id": str(world.team.id), "name": world.team.name},
            "scan_id": str(world.scan.id),
            "report_type": "sbom",
            "format": "cyclonedx-json",
            "size_bytes": 10,
        }
    ]
    raw = json.dumps(body)
    assert CLIENT_IP not in raw and USER_AGENT not in raw


def test_the_type_values_match_the_column() -> None:
    from typing import get_args

    assert set(get_args(AdminReportType)) == set(REPORT_TYPE_VALUES)


def test_the_screen_has_the_same_types_and_period() -> None:
    """`tests/contracts/admin-report-download-types.json`, which the frontend
    catalog test reads as well."""
    contract = json.loads(
        (
            Path(__file__).resolve().parents[5]
            / "tests"
            / "contracts"
            / "admin-report-download-types.json"
        ).read_text()
    )

    assert sorted(contract["types"]) == sorted(REPORT_TYPE_VALUES)
    assert contract["type_period_days"] == TYPE_PERIOD_DAYS


async def test_every_type_the_column_holds_can_be_listed(client: AsyncClient) -> None:
    world = await _world(client)
    for minute, kind in enumerate(REPORT_TYPE_VALUES):
        _add(world, at=NOW - timedelta(minutes=minute), report_type=kind)

    body = await _get(client, world, project_id=str(world.project.id))

    assert [item["report_type"] for item in body["items"]] == list(REPORT_TYPE_VALUES)


# ---------------------------------------------------------------------------
# Filters
# ---------------------------------------------------------------------------


async def test_each_filter_narrows_the_list(client: AsyncClient) -> None:
    mine = await _world(client)
    other = await _world(client)
    base = NOW - timedelta(days=3)
    a = _add(mine, at=base)
    b = _add(mine, at=base + timedelta(hours=1), user_id=mine.group_admin.id)
    c = _add(mine, at=base + timedelta(hours=2), report_type="notice")
    d = _add(other, at=base + timedelta(hours=3), user_id=mine.developer.id)

    project = str(mine.project.id)
    assert _ids(await _get(client, mine, project_id=project)) == [c, b, a]
    assert _ids(await _get(client, mine, team_id=str(mine.team.id))) == [c, b, a]
    assert _ids(await _get(client, mine, user_id=str(mine.developer.id))) == [d, c, a]
    assert _ids(await _get(client, mine, user_id=str(mine.developer.id), project_id=project)) == [
        c,
        a,
    ]
    assert _ids(await _get(client, mine, project_id=project, type="notice")) == [c]
    assert _ids(
        await _get(
            client,
            mine,
            project_id=project,
            **{"from": (base + timedelta(minutes=30)).isoformat()},
            to=(base + timedelta(hours=1)).isoformat(),
        )
    ) == [b]


async def test_a_row_at_the_start_of_the_period_is_in_it(client: AsyncClient) -> None:
    world = await _world(client)
    at = NOW - timedelta(days=2)
    row_id = _add(world, at=at)
    _add(world, at=at - timedelta(microseconds=1))

    body = await _get(
        client, world, project_id=str(world.project.id), **{"from": at.isoformat()}
    )

    assert _ids(body) == [row_id]


async def test_type_alone_reads_only_the_period_it_is_given(client: AsyncClient) -> None:
    world = await _world(client)
    at = datetime(1981, 3, 4, tzinfo=UTC) + timedelta(seconds=uuid.uuid4().int % 10_000_000)
    wanted = _add(world, at=at, report_type="vex_export")
    _add(world, at=at, report_type="sbom")

    body = await _get(
        client,
        world,
        type="vex_export",
        **{"from": (at - timedelta(seconds=1)).isoformat()},
        to=(at + timedelta(seconds=1)).isoformat(),
    )

    assert _ids(body) == [wanted]


@pytest.mark.parametrize(
    ("params", "status"),
    [
        ({}, 422),
        ({"from": (NOW - timedelta(days=TYPE_PERIOD_DAYS + 1)).isoformat()}, 422),
        ({"to": NOW.isoformat()}, 422),
        ({"from": (NOW - timedelta(days=TYPE_PERIOD_DAYS - 1)).isoformat()}, 200),
        (
            {
                "from": "2001-01-01T00:00:00Z",
                "to": (
                    datetime(2001, 1, 1, tzinfo=UTC) + timedelta(days=TYPE_PERIOD_DAYS)
                ).isoformat(),
            },
            200,
        ),
    ],
)
async def test_type_without_user_or_project_needs_a_bounded_period(
    client: AsyncClient, params: dict[str, str], status: int
) -> None:
    world = await _world(client)

    for extra in ({}, {"team_id": str(world.team.id)}):
        response = await client.get(
            URL, params={"type": "notice", **params, **extra}, headers=_bearer(world.admin)
        )

        assert response.status_code == status, response.text
        if status == 422:
            assert response.json()["type"] == "urn:trustedoss:problem:download_period_required"


async def test_a_user_or_project_lifts_the_period_requirement(client: AsyncClient) -> None:
    world = await _world(client)

    for params in ({"user_id": str(world.developer.id)}, {"project_id": str(world.project.id)}):
        await _get(client, world, type="notice", **params)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("type", "nope"),
        ("type", ""),
        ("user_id", "not-a-uuid"),
        ("user_id", str(uuid.uuid4())),
        ("project_id", str(uuid.uuid4())),
        ("team_id", str(uuid.uuid4())),
        ("from", "yesterday"),
        ("from", "0001-01-01T00:00:00+09:00"),
        ("to", "9999-12-31T23:59:59-09:00"),
        ("cursor", "not-a-cursor"),
        ("cursor", _cursor("0001-01-01T00:00:00+09:00")),
        ("limit", "0"),
        ("limit", "101"),
    ],
)
async def test_an_unreadable_or_unknown_value_is_refused(
    client: AsyncClient, name: str, value: str
) -> None:
    world = await _world(client)

    response = await client.get(URL, params={name: value}, headers=_bearer(world.admin))

    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith("application/problem+json")


@pytest.mark.parametrize(
    ("name", "value"),
    [("from", "0001-01-01T00:00:00Z"), ("to", "9999-12-31T23:59:59.999999Z")],
)
async def test_an_extreme_time_that_can_be_stored_is_accepted(
    client: AsyncClient, name: str, value: str
) -> None:
    world = await _world(client)
    row_id = _add(world, at=NOW)

    body = await _get(client, world, project_id=str(world.project.id), **{name: value})

    assert _ids(body) == [row_id]


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("narrow", ["user_id", "project_id", "team_id", "period"])
async def test_rows_of_one_instant_are_neither_skipped_nor_repeated(
    client: AsyncClient, narrow: str
) -> None:
    world = await _world(client)
    at = datetime(1975, 1, 1, tzinfo=UTC) + timedelta(seconds=uuid.uuid4().int % 100_000_000)
    made = {_add(world, at=at) for _ in range(7)}
    older = _add(world, at=at - timedelta(microseconds=1))
    params: dict[str, str] = {
        "user_id": {"user_id": str(world.developer.id)},
        "project_id": {"project_id": str(world.project.id)},
        "team_id": {"team_id": str(world.team.id)},
        "period": {
            "from": (at - timedelta(seconds=1)).isoformat(),
            "to": (at + timedelta(seconds=1)).isoformat(),
        },
    }[narrow]

    seen: list[str] = []
    cursor: str | None = None
    for _ in range(10):
        body = await _get(
            client, world, limit=3, **params, **({"cursor": cursor} if cursor else {})
        )
        seen.extend(_ids(body))
        cursor = body["next_cursor"]
        assert body["has_more"] is (cursor is not None)
        if cursor is None:
            break

    assert len(seen) == len(set(seen)) == 8
    assert set(seen[:7]) == made and seen[7] == older


async def test_a_last_page_of_exactly_the_limit_says_nothing_follows(
    client: AsyncClient,
) -> None:
    world = await _world(client)
    for minute in range(3):
        _add(world, at=NOW - timedelta(minutes=minute))

    body = await _get(client, world, project_id=str(world.project.id), limit=3)

    assert len(body["items"]) == 3
    assert body["has_more"] is False and body["next_cursor"] is None


# ---------------------------------------------------------------------------
# What is left when something goes
# ---------------------------------------------------------------------------


async def test_after_a_download_an_anonymisation_and_the_scan_and_team_going(
    client: AsyncClient,
) -> None:
    """One sequence, through the real download, command and delete paths."""
    world = await _world(client)
    async with _factory(client)() as session:
        subject_id, subject_email, _ = await _approved_subject(session)
        await make_membership(
            session, user=await session.get(User, subject_id), team=world.team, role="developer"
        )
        subject = await session.get(User, subject_id)
    project = str(world.project.id)

    download = await client.get(
        f"/v1/projects/{project}/sbom",
        params={"format": "cyclonedx-json"},
        headers={**_bearer(subject), "User-Agent": USER_AGENT},
    )
    assert download.status_code == 200, download.text
    [row] = (await _get(client, world, project_id=project))["items"]
    assert row["user"]["email"] == subject_email
    assert row["scan_id"] == str(world.scan.id)
    assert row["size_bytes"] == len(download.content)

    async with _factory(client)() as session:
        from core.audit import install_audit_listeners
        from scripts.anonymise_user import anonymise

        install_audit_listeners(_factory(client))
        await anonymise(session, subject_id=subject_id)
    [row] = (await _get(client, world, project_id=project))["items"]
    assert row["user"]["email"] == f"anonymised-{subject_id.hex}@invalid"
    assert subject_email not in json.dumps(row) and USER_AGENT not in json.dumps(row)

    async with _factory(client)() as session:
        await session.execute(sa.delete(Scan).where(Scan.id == world.scan.id))
        await session.commit()
    [row] = (await _get(client, world, project_id=project))["items"]
    assert row["scan_id"] is None

    # Deleting a project in the product archives it: the row stays.
    archived = await client.delete(f"/v1/projects/{project}", headers=_bearer(world.admin))
    assert archived.status_code == 204, archived.text
    assert len((await _get(client, world, project_id=project))["items"]) == 1

    removed = await client.delete(f"/v1/admin/teams/{world.team.id}", headers=_bearer(world.admin))
    assert removed.status_code == 204, removed.text
    gone = await client.get(URL, params={"project_id": project}, headers=_bearer(world.admin))
    assert gone.status_code == 422, gone.text
    async with _factory(client)() as session:
        left = await session.scalar(
            sa.select(sa.func.count())
            .select_from(ReportDownload)
            .where(ReportDownload.project_id == world.project.id)
        )
        actions = (
            await session.execute(
                sa.select(AuditLog.action, AuditLog.target_table).where(
                    AuditLog.target_id == str(world.team.id)
                )
            )
        ).all()
    assert left == 0
    # What the guide says: the audit log has the team's deletion.
    assert ("delete", "groups") in [tuple(a) for a in actions]


async def test_a_deleted_user_row_leaves_the_download_without_a_user(
    client: AsyncClient,
) -> None:
    world = await _world(client)
    async with _factory(client)() as session:
        gone = await make_user(session)
    row_id = _add(world, at=NOW, user_id=gone.id)

    async with _factory(client)() as session:
        await session.execute(sa.delete(User).where(User.id == gone.id))
        await session.commit()

    [row] = (await _get(client, world, project_id=str(world.project.id)))["items"]
    assert (row["id"], row["user"]) == (row_id, None)


# ---------------------------------------------------------------------------
# Plans
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("narrow", "newer", "old_rows", "index"),
    [
        ("user", 30000, 5, "ix_report_downloads_user_created_at"),
        ("project", 30000, 5, "ix_report_downloads_project_created_at"),
        ("team", 30000, 5, "ix_report_downloads_team_created_at"),
        # Most of the table, all of it older than the rest: the planner expects
        # to fill a page soon by walking the time index, and would read every
        # newer row first. Smaller tables do not show it.
        ("project", 20000, 80000, "ix_report_downloads_project_created_at"),
        ("team", 20000, 80000, "ix_report_downloads_team_created_at"),
        ("none", 30000, 5, "ix_report_downloads_created_at_id"),
    ],
)
def test_a_value_with_only_old_rows_is_found_through_its_index(
    narrow: str, newer: int, old_rows: int, index: str
) -> None:
    """Many newer rows of others, old ones of ours. Walking the time index and
    filtering would read all the newer ones first. Everything is rolled back."""
    engine = sa.create_engine(database_url_sync())
    with engine.connect() as conn:
        transaction = conn.begin()
        ids = {
            name: conn.execute(sa.text(query)).scalar_one()
            for name, query in {
                "org": "INSERT INTO organizations (id, name, slug) VALUES "
                "(gen_random_uuid(), 'am5b-plan-' || gen_random_uuid(), "
                "'am5b-plan-' || gen_random_uuid()) RETURNING id",
                "user": "SELECT gen_random_uuid()",
            }.items()
        }
        conn.execute(
            sa.text(
                "INSERT INTO users (id, email, hashed_password) VALUES "
                "(:id, 'am5b-' || :id || '@example.com', 'x')"
            ),
            {"id": ids["user"]},
        )
        made = {}
        for who in ("busy", "quiet"):
            team = conn.execute(
                sa.text(
                    "INSERT INTO groups (id, organization_id, name, slug) VALUES "
                    "(gen_random_uuid(), :org, CAST(:n AS text), CAST(:n AS text)) RETURNING id"
                ),
                {"org": ids["org"], "n": f"am5b-{who}-{uuid.uuid4().hex}"},
            ).scalar_one()
            project = conn.execute(
                sa.text(
                    "INSERT INTO projects (id, group_id, name, slug) VALUES "
                    "(gen_random_uuid(), :team, 'p', :slug) RETURNING id"
                ),
                {"team": team, "slug": f"am5b-{uuid.uuid4().hex}"},
            ).scalar_one()
            made[who] = (team, project)
        insert = sa.text(
            "INSERT INTO report_downloads (project_id, team_id, user_id, report_type, format, "
            "created_at) SELECT :project, :team, :user, 'sbom', 'x', "
            "CAST(:start AS timestamptz) + g * interval '1 second' FROM generate_series(1, :n) g"
        )
        # Oldest first, so that rows lie on disk in time order as they would.
        team, project = made["quiet"]
        conn.execute(
            insert,
            {
                "project": project,
                "team": team,
                "user": ids["user"],
                "start": datetime(1990, 1, 1, tzinfo=UTC),
                "n": old_rows,
            },
        )
        busy_team, busy_project = made["busy"]
        conn.execute(
            insert,
            {
                "project": busy_project,
                "team": busy_team,
                "user": None,
                "start": NOW,
                "n": newer,
            },
        )
        conn.execute(sa.text("ANALYZE report_downloads"))
        filters: dict[str, Any] = {
            "user": {"user_id": ids["user"]},
            "project": {"project_id": project},
            "team": {"team_id": team},
            "none": {},
        }[narrow]
        compiled = download_query(**filters).compile(dialect=postgresql.dialect())
        plan = "\n".join(
            row[0] for row in conn.exec_driver_sql(f"EXPLAIN {compiled}", compiled.params)
        )
        transaction.rollback()
    engine.dispose()

    assert index in plan, plan
    assert "Seq Scan on report_downloads" not in plan, plan
