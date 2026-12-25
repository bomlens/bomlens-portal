# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The reported ``service`` and ``environment`` upload fields (stage 3, unit
3-09) on real Postgres and Redis.

What it pins (D3-8: reported values, a link suggestion and nothing else):

* the upload: with ``SECURITY_CHECK_REPORTED_SERVICE_ENABLED`` off both names
  are unknown fields (``ignored_fields``, nothing stored), as on a server
  before 0.31; on, they are normalized and stored on the run row; a value
  outside the rules, injection-shaped ones included, is not stored and is
  listed in ``ignored_fields`` without refusing the upload; a client of
  contract 1 as it was (no new field) gets the same answer either way; a
  repeated field is still 422; a replay keeps the first upload's values;
  the database refuses what the parser would never write;
* priority: a run that reports another service and ``non_production`` for a
  project of an exposed production service changes no stored priority, no
  tier of the findings list for any service, no service attribute and no
  link, recomputed from nothing both ways;
* the suggestions route: off (either switch) it answers what an unknown
  path answers and the document leaves it and the two request fields out;
  404 then 403 by visibility and grade; it lists only projects the caller
  could link whose newest report names the service (no case), and writes
  nothing.

Every assertion about a write reads committed rows through a session that
did not write them (hardening rule 6).
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import api.v1.security_checks as api_module
from core.db import sync_session_scope
from core.security import CurrentUser, create_access_token
from models import APIKey, AuditLog, Project, SecurityCheckRun, SecurityFinding, User
from models.security_check_vocab import CHECK_TYPE_VALUES
from models.service import Service, ServiceProject
from services import finding_priority_store as store
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)
from tests._security_check_ingest import ingest_run, seed_upload
from tests._security_check_upload import (
    SARIF,
    BodyProbe,
    build_body,
    issue_key,
    post_upload,
    upload_client,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

SWITCH = "SECURITY_CHECK_REPORTED_SERVICE_ENABLED"
PROBLEM_JSON = "application/problem+json"
PRIORITY = ("priority_tier", "priority_key", "priority_reasons", "priority_model")


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("DISK_HARD_LIMIT_PCT", "100")


@pytest.fixture(autouse=True)
def _no_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_module, "enqueue_security_check_ingest", lambda *_a: True)


def _run(run_id: Any) -> SecurityCheckRun:
    with sync_session_scope() as s:
        row = s.get(SecurityCheckRun, uuid.UUID(str(run_id)))
        assert row is not None
        s.expunge(row)
        return row


# ---------------------------------------------------------------------------
# The upload
# ---------------------------------------------------------------------------


@pytest.fixture
async def uploads(db_factory: async_sessionmaker[Any]) -> AsyncIterator[dict[str, Any]]:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        developer = await make_user(session)
        await make_membership(session, user=developer, team=team, role="developer")
    _key_id, token = await issue_key(db_factory, issuer=developer, project_id=project.id)
    async with upload_client() as (client, _app):
        yield {"client": client, "project": project.id, "token": token}


async def _send(ctx: dict[str, Any], fields: list[tuple[str, str]], **kw: Any) -> Any:
    return await post_upload(
        ctx["client"],
        ctx["project"],
        ctx["token"],
        fields=[("check_type", "sast"), *fields],
        **kw,
    )


async def test_off_both_names_are_unknown_fields_and_nothing_is_stored(
    uploads: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(SWITCH, raising=False)
    answer = await _send(uploads, [("service", "payments"), ("environment", "production")])
    assert answer.status_code == 202, answer.text
    assert answer.json()["ignored_fields"] == ["service", "environment"]
    run = _run(answer.json()["run_id"])
    assert (run.reported_service, run.reported_environment) == (None, None)


async def test_on_the_values_are_normalized_and_stored(
    uploads: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    answer = await _send(
        uploads, [("service", "  Payments\t API / eu-1 "), ("environment", " Non_Production ")]
    )
    assert answer.status_code == 202, answer.text
    assert answer.json()["ignored_fields"] == []
    run = _run(answer.json()["run_id"])
    assert run.reported_service == "Payments API / eu-1"
    assert run.reported_environment == "non_production"


@pytest.mark.parametrize("switch", ["true", None])
async def test_a_client_that_sends_neither_gets_the_same_answer(
    uploads: dict[str, Any], monkeypatch: pytest.MonkeyPatch, switch: str | None
) -> None:
    if switch is None:
        monkeypatch.delenv(SWITCH, raising=False)
    else:
        monkeypatch.setenv(SWITCH, switch)
    answer = await _send(uploads, [("trigger", "push")])
    assert answer.status_code == 202, answer.text
    body = answer.json()
    assert body["ignored_fields"] == []
    assert body["contract_version"] == 1
    run = _run(body["run_id"])
    assert (run.reported_service, run.reported_environment) == (None, None)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("service", "<script>alert(1)</script>"),
        ("service", "x'; DROP TABLE security_check_runs; --"),
        ("service", 'svc" onmouseover="x'),
        ("service", "pay\u202ements"),  # right-to-left override
        ("service", "pay\u200bments"),  # zero-width space
        ("service", "pay\x00ments"),
        ("service", "pay\x1bments"),
        ("service", "a" * 256),
        ("service", " \t "),
        ("service", "${jndi:ldap://x/a}"),
        ("environment", "prod"),
        ("environment", "development"),
        ("environment", "unknown"),
        ("environment", "ｐｒｏｄｕｃｔｉｏｎ"),  # full width: not folded
        ("environment", "production\x00"),
    ],
)
async def test_a_value_outside_the_rules_is_left_out_and_listed(
    uploads: dict[str, Any], monkeypatch: pytest.MonkeyPatch, field: str, value: str
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    other = "environment" if field == "service" else "service"
    good = {"service": "payments", "environment": "production"}[other]
    answer = await _send(uploads, [(field, value), (other, good)])
    assert answer.status_code == 202, answer.text
    assert answer.json()["ignored_fields"] == [field]
    run = _run(answer.json()["run_id"])
    stored = {"service": run.reported_service, "environment": run.reported_environment}
    assert stored[field] is None
    assert stored[other] == good


async def test_the_longest_service_is_kept(
    uploads: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    name = "서" * 255
    answer = await _send(uploads, [("service", name)])
    assert answer.json()["ignored_fields"] == []
    assert _run(answer.json()["run_id"]).reported_service == name


async def test_a_repeated_field_is_still_refused(
    uploads: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    answer = await _send(uploads, [("service", "a"), ("service", "b")])
    assert answer.status_code == 422
    assert answer.headers["content-type"].startswith(PROBLEM_JSON)
    assert answer.json()["type"].endswith("security-check-duplicate-field")


async def test_a_replay_keeps_the_values_of_the_first_upload(
    uploads: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    first = await _send(
        uploads, [("run_key", "job-1"), ("service", "payments"), ("environment", "production")]
    )
    again = await _send(
        uploads,
        [("run_key", "job-1"), ("service", "batch"), ("environment", "non_production")],
    )
    assert (first.status_code, again.status_code) == (202, 200)
    assert again.json()["run_id"] == first.json()["run_id"]
    run = _run(first.json()["run_id"])
    assert (run.reported_service, run.reported_environment) == ("payments", "production")


@pytest.mark.parametrize(
    ("column", "value"),
    [("reported_environment", "staging"), ("reported_service", "  ")],
)
async def test_the_database_refuses_what_the_parser_never_writes(
    uploads: dict[str, Any], column: str, value: str
) -> None:
    with pytest.raises(IntegrityError):
        seed_upload(uploads["project"], SARIF, write_file=False, **{column: value})


# ---------------------------------------------------------------------------
# Priority never reads a report
# ---------------------------------------------------------------------------


def _priority_world() -> dict[str, Any]:
    async def make() -> dict[str, Any]:
        from core.config import database_url
        from services import service_catalog as catalog

        engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        root = CurrentUser(
            id=uuid.uuid4(), email="root@example.com", role="super_admin", is_superuser=True
        )
        try:
            async with factory() as session:
                # The links below are fixtures: they must apply, not wait for approval.
                org = await make_organization(session, policy_change_approval="off")
                team = await make_team(session, organization=org)
                project = await make_project(session, team=team)
                developer = await make_user(session)
                await make_membership(session, user=developer, team=team, role="developer")
                services = {}
                for name, exposure, environment in (
                    ("edge", "internet", "production"),
                    ("batch", "internal", "non_production"),
                ):
                    view = await catalog.create_service(
                        session,
                        root,
                        owner_group_id=team.id,
                        name=f"{name}-{uuid.uuid4().hex[:6]}",
                        owner_team=None,
                        exposure=exposure,
                        environment=environment,
                        data_classification="unknown",
                    )
                    services[name] = view.service.id
                # Only the exposed production service holds the project.
                await catalog.link_project(session, root, services["edge"], project.id)
                return {"project": project.id, "developer": developer, "services": services}
        finally:
            await engine.dispose()

    return asyncio.run(make())


def _recompute_from_nothing(project_id: uuid.UUID) -> None:
    with sync_session_scope() as s:
        s.execute(
            sa.update(SecurityFinding)
            .where(SecurityFinding.project_id == project_id)
            .values(**dict.fromkeys((*PRIORITY, "priority_computed_at")))
        )
        s.commit()
    summary = store.recompute_pairs(
        [(project_id, gate) for gate in CHECK_TYPE_VALUES], cause="test"
    )
    assert summary.failed == 0 and summary.busy == 0, summary


def _stored(project_id: uuid.UUID) -> dict[str, tuple[Any, ...]]:
    with sync_session_scope() as s:
        rows = s.execute(
            select(
                SecurityFinding.fingerprint, *(getattr(SecurityFinding, c) for c in PRIORITY)
            ).where(SecurityFinding.project_id == project_id)
        ).all()
    return {r[0]: tuple(r[1:]) for r in rows}


def _service_state(ids: dict[str, uuid.UUID]) -> list[tuple[Any, ...]]:
    with sync_session_scope() as s:
        services = s.execute(
            select(Service.id, Service.exposure, Service.environment).where(
                Service.id.in_(ids.values())
            )
        ).all()
        links = s.execute(
            select(ServiceProject.service_id, ServiceProject.project_id).where(
                ServiceProject.service_id.in_(ids.values())
            )
        ).all()
    return sorted(map(tuple, services)) + sorted(map(tuple, links))


@pytest.fixture
def priority_world(monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv(SWITCH, "true")
    monkeypatch.delenv("PRIORITY_STORAGE_ENABLED", raising=False)
    world = _priority_world()
    pid = world["project"]
    for gate, name, hours in (
        ("sca", fx.GRYPE_CVE, 0),
        ("sast", fx.SEMGREP, 1),
        ("secret_detection", fx.GITLEAKS_SQUASH, 2),
    ):
        run_id = seed_upload(
            pid,
            (fx.FIXTURES / name).read_bytes(),
            check_type=gate,
            received_at=datetime.now(tz=UTC) - timedelta(hours=10 - hours),
            trigger="push",
        )
        assert ingest_run(run_id)["status"] == "completed"
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    yield world


async def _listed_priorities(world: dict[str, Any]) -> dict[str, Any]:
    from api.v1.security_findings import router
    from tests._security_check_upload import build_app, jwt_for

    app = build_app()
    app.include_router(router)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            answer = await client.get(
                f"/v1/projects/{world['project']}/findings",
                params={"limit": 100, "sort": "priority"},
                headers={"authorization": f"Bearer {jwt_for(world['developer'])}"},
            )
    finally:
        engine = getattr(app.state, "engine", None)
        if engine is not None:
            await engine.dispose()
    assert answer.status_code == 200, answer.text
    return {
        item["id"]: (
            item["priority_tier"],
            item["priority_reasons"],
            item["service_priorities"],
        )
        for item in answer.json()["items"]
    }


async def test_a_report_changes_no_priority_exposure_or_link(
    priority_world: dict[str, Any],
) -> None:
    world = priority_world
    pid = world["project"]
    await asyncio.to_thread(_recompute_from_nothing, pid)
    stored_before = _stored(pid)
    listed_before = await _listed_priorities(world)
    services_before = _service_state(world["services"])
    assert stored_before and all(v[0] is not None for v in stored_before.values())
    assert any(entry[2] for entry in listed_before.values()), "no service tier to compare"

    # Every run of the project now reports the internal non-production
    # service, the newest one too, as a key holder could.
    with sync_session_scope() as s:
        batch = s.get(Service, world["services"]["batch"])
        assert batch is not None
        batch_name = batch.name
        s.execute(
            sa.update(SecurityCheckRun)
            .where(SecurityCheckRun.project_id == pid)
            .values(reported_service=batch_name, reported_environment="non_production")
        )
        s.commit()
    run_id = seed_upload(
        pid,
        (fx.FIXTURES / fx.SEMGREP).read_bytes(),
        check_type="sast",
        trigger="push",
        reported_service=batch_name,
        reported_environment="non_production",
    )
    assert (await asyncio.to_thread(ingest_run, run_id))["status"] == "completed"
    await asyncio.to_thread(_recompute_from_nothing, pid)

    assert _stored(pid) == stored_before
    assert await _listed_priorities(world) == listed_before
    assert _service_state(world["services"]) == services_before


# ---------------------------------------------------------------------------
# The suggestions route
# ---------------------------------------------------------------------------


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app as fastapi_app

    transport = ASGITransport(app=fastapi_app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _auth(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


async def _suggestion_world(db_factory: async_sessionmaker[Any]) -> dict[str, Any]:
    from services import service_catalog as catalog

    root = CurrentUser(
        id=uuid.uuid4(), email="root@example.com", role="super_admin", is_superuser=True
    )
    async with db_factory() as session:
        org = await make_organization(session, policy_change_approval="off")
        owner = await make_team(session, organization=org)
        child = await make_team(session, organization=org, parent=owner)
        sibling = await make_team(session, organization=org)
        other_org = await make_organization(session, policy_change_approval="off")
        other_group = await make_team(session, organization=other_org)
        users: dict[str, User] = {}
        for name, memberships in (
            ("admin", [(owner, "group_admin")]),
            ("developer", [(owner, "developer")]),
            ("viewer", [(owner, "viewer")]),
            ("outsider", [(sibling, "group_admin")]),
            ("stranger", [(other_group, "group_admin")]),
            # Reads the sibling's and the other organization's projects too,
            # so only the tree and organization checks keep them out.
            ("admin_both", [(owner, "group_admin"), (sibling, "viewer"), (other_group, "viewer")]),
        ):
            user = await make_user(session)
            for group, grade in memberships:
                await make_membership(session, user=user, team=group, role=grade)
            users[name] = user
        users["super"] = await make_user(session, is_superuser=True)
        projects = {
            "own": await make_project(session, team=owner),
            "child": await make_project(session, team=child),
            "sibling": await make_project(session, team=sibling),
            "other_org": await make_project(session, team=other_group),
            "archived": await make_project(session, team=child, archived=True),
            "linked": await make_project(session, team=owner),
            "contradicted": await make_project(session, team=owner),
            "silent": await make_project(session, team=owner),
            "older_own": await make_project(session, team=owner),
        }
        name = f"Payments-{uuid.uuid4().hex[:6]}"
        view = await catalog.create_service(
            session,
            root,
            owner_group_id=owner.id,
            name=name,
            owner_team=None,
            exposure="internet",
            environment="production",
            data_classification="unknown",
        )
        service_id = view.service.id
        await catalog.link_project(session, root, service_id, projects["linked"].id)
    now = datetime.now(tz=UTC)
    reports: list[tuple[str, str | None, str | None, int]] = [
        # project, reported service, environment, minutes ago
        ("own", name.upper(), "non_production", 5),
        ("child", f" {name.lower()} ", None, 3),
        ("older_own", name, "production", 30),
        ("sibling", name, "production", 1),
        ("other_org", name, "production", 1),
        ("archived", name, "production", 1),
        ("linked", name, "production", 1),
        ("contradicted", name, "production", 20),
        ("contradicted", "another-service", "production", 2),
        # A later run without a report does not hide the earlier one.
        ("own", None, None, 1),
    ]
    for project, service, environment, minutes in reports:
        seed_upload(
            projects[project].id,
            SARIF,
            write_file=False,
            received_at=now - timedelta(minutes=minutes),
            reported_service=service.strip() if service else None,
            reported_environment=environment,
        )
    return {
        "service": service_id,
        "name": name,
        "users": users,
        "projects": {key: p.id for key, p in projects.items()},
    }


def _url(service_id: Any) -> str:
    return f"/v1/services/{service_id}/link-suggestions"


def _unknown(path: str) -> str:
    return path.replace("/v1/services", "/v1/no-such-surface", 1)


@pytest.mark.parametrize(
    ("services", "reported"), [("false", "true"), ("true", "false"), ("false", "false")]
)
@pytest.mark.parametrize("slash", ["", "/"])
async def test_off_the_route_answers_like_an_unknown_path(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    services: str,
    reported: str,
    slash: str,
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", services)
    monkeypatch.setenv(SWITCH, reported)
    world = await _suggestion_world(db_factory)
    path = _url(world["service"]) + slash
    headers = _auth(world["users"]["admin"])
    answer = await client.get(path, headers=headers, follow_redirects=False)
    unknown = await client.get(_unknown(path), headers=headers, follow_redirects=False)
    assert unknown.status_code == answer.status_code == 404
    assert answer.headers["content-type"] == unknown.headers["content-type"] == PROBLEM_JSON
    got, expected = answer.json(), unknown.json()
    assert got.pop("instance") == path
    expected.pop("instance")
    assert got == expected


def _sarif_body_fields(document: dict[str, Any]) -> set[str]:
    operation = document["paths"]["/v1/projects/{project_id}/security-checks/sarif"]["post"]
    schema = operation["requestBody"]["content"]["multipart/form-data"]["schema"]
    return set(schema["properties"])


@pytest.mark.parametrize("reported", ["true", "false"])
async def test_the_document_follows_the_switch(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, reported: str
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv(SWITCH, reported)
    document = (await client.get("/openapi.json")).json()
    on = reported == "true"
    assert ("/v1/services/{service_id}/link-suggestions" in document["paths"]) is on
    assert ({"service", "environment"} <= _sarif_body_fields(document)) is on
    assert {"check_type", "sarif", "reported_outcome"} <= _sarif_body_fields(document)
    assert ("ServiceLinkSuggestionOut" in document["components"]["schemas"]) is on
    # The cached document is rebuilt when the switch reads differently.
    monkeypatch.setenv(SWITCH, "false" if on else "true")
    flipped = (await client.get("/openapi.json")).json()
    assert ("/v1/services/{service_id}/link-suggestions" in flipped["paths"]) is not on


@pytest.mark.parametrize(
    ("who", "status"),
    [
        ("stranger", 404),
        ("outsider", 404),
        ("viewer", 403),
        ("developer", 403),
        ("admin", 200),
        ("admin_both", 200),
        ("super", 200),
    ],
)
async def test_visibility_then_grade(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    who: str,
    status: int,
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv(SWITCH, "true")
    world = await _suggestion_world(db_factory)
    answer = await client.get(_url(world["service"]), headers=_auth(world["users"][who]))
    assert answer.status_code == status, answer.text
    if status != 200:
        assert answer.headers["content-type"] == PROBLEM_JSON
        assert world["name"] not in answer.text
    missing = await client.get(_url(uuid.uuid4()), headers=_auth(world["users"][who]))
    assert missing.status_code == 404


@pytest.mark.parametrize("who", ["admin", "admin_both", "super"])
async def test_only_projects_the_caller_could_link_whose_last_report_names_it(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    who: str,
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv(SWITCH, "true")
    world = await _suggestion_world(db_factory)
    answer = await client.get(_url(world["service"]), headers=_auth(world["users"][who]))
    assert answer.status_code == 200, answer.text
    body = answer.json()
    ids = {key: str(value) for key, value in world["projects"].items()}
    got = [item["project_id"] for item in body["items"]]
    # Newest report first: child (3 min), own (5 min), older_own (30 min).
    assert got == [ids["child"], ids["own"], ids["older_own"]]
    assert body["total"] == 3
    own = next(i for i in body["items"] if i["project_id"] == ids["own"])
    assert own["reported_service"] == world["name"].upper()
    assert own["reported_environment"] == "non_production"
    child = next(i for i in body["items"] if i["project_id"] == ids["child"])
    assert child["reported_environment"] is None
    paged = await client.get(
        _url(world["service"]),
        params={"page": 2, "page_size": 2},
        headers=_auth(world["users"][who]),
    )
    assert [i["project_id"] for i in paged.json()["items"]] == [ids["older_own"]]
    assert paged.json()["total"] == 3


async def test_listing_writes_nothing(
    client: AsyncClient, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv(SWITCH, "true")
    world = await _suggestion_world(db_factory)

    def snapshot() -> tuple[Any, ...]:
        with sync_session_scope() as s:
            service = s.execute(
                select(Service.exposure, Service.environment, Service.updated_at).where(
                    Service.id == world["service"]
                )
            ).one()
            links = s.execute(
                select(ServiceProject.project_id).where(
                    ServiceProject.service_id == world["service"]
                )
            ).all()
            audits = s.execute(
                select(sa.func.count())
                .select_from(AuditLog)
                .where(AuditLog.target_table.in_(("services", "service_projects")))
            ).scalar_one()
            projects = s.execute(
                select(Project.id, Project.updated_at).where(
                    Project.id.in_(world["projects"].values())
                )
            ).all()
        return tuple(service), sorted(links), audits, sorted(projects)

    before = snapshot()
    answer = await client.get(_url(world["service"]), headers=_auth(world["users"]["admin"]))
    assert answer.status_code == 200 and answer.json()["total"] == 3
    assert snapshot() == before


# Review follow-ups (PR #855): decode failures, matching, source.


@pytest.mark.parametrize("field", ["service", "environment"])
async def test_a_value_that_is_not_utf8_is_left_out_and_listed(
    uploads: dict[str, Any], monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    other = "environment" if field == "service" else "service"
    good = {"service": "payments", "environment": "production"}[other]
    body = build_body([("check_type", "sast"), (field, b"pay\xffments"), (other, good)])  # type: ignore[list-item]
    answer = await post_upload(
        uploads["client"], uploads["project"], uploads["token"], BodyProbe(body)
    )
    assert answer.status_code == 202, answer.text
    assert answer.json()["ignored_fields"] == [field]
    run = _run(answer.json()["run_id"])
    stored = {"service": run.reported_service, "environment": run.reported_environment}
    assert stored[field] is None
    assert stored[other] == good


async def test_a_known_field_that_is_not_utf8_is_still_refused(
    uploads: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    body = build_body([("check_type", "sast"), ("ref", b"main\xff")])  # type: ignore[list-item]
    answer = await post_upload(
        uploads["client"], uploads["project"], uploads["token"], BodyProbe(body)
    )
    assert answer.status_code == 422
    assert answer.headers["content-type"].startswith(PROBLEM_JSON)


async def _match_world(db_factory: async_sessionmaker[Any]) -> dict[str, Any]:
    """A service named in full-width letters and projects whose CI reported
    the name in other forms, with keyed and signed-in uploads."""
    from services import service_catalog as catalog

    root = CurrentUser(
        id=uuid.uuid4(), email="root@example.com", role="super_admin", is_superuser=True
    )
    tag = uuid.uuid4().hex[:6]
    async with db_factory() as session:
        org = await make_organization(session, policy_change_approval="off")
        owner = await make_team(session, organization=org)
        child = await make_team(session, organization=org, parent=owner)
        sibling = await make_team(session, organization=org)
        other_org = await make_organization(session, policy_change_approval="off")
        other_group = await make_team(session, organization=other_org)
        admin = await make_user(session)
        await make_membership(session, user=admin, team=owner, role="group_admin")
        uploader = await make_user(session)
        projects = {
            "own": await make_project(session, team=owner),
            "child": await make_project(session, team=child),
        }

        async def service(group: Any, name: str) -> uuid.UUID:
            view = await catalog.create_service(
                session,
                root,
                owner_group_id=group.id,
                name=name,
                owner_team=None,
                exposure="internet",
                environment="production",
                data_classification="unknown",
            )
            return view.service.id

        services = {"main": await service(owner, f"Ｐａｙ-{tag}")}
        groups = {"owner": owner, "child": child, "sibling": sibling, "other": other_group}
    key_id, _token = await issue_key(db_factory, issuer=uploader, project_id=projects["own"].id)
    now = datetime.now(tz=UTC)
    runs = {
        # Stored already NFKC-normalized, as the upload stores it.
        "own": seed_upload(
            projects["own"].id,
            SARIF,
            write_file=False,
            received_at=now - timedelta(minutes=2),
            reported_service=f"PAY-{tag}",
            api_key_id=key_id,
            uploaded_by_user_id=uploader.id,
        ),
        "child": seed_upload(
            projects["child"].id,
            SARIF,
            write_file=False,
            received_at=now - timedelta(minutes=1),
            reported_service=f"pay-{tag.upper()}",
            uploaded_by_user_id=uploader.id,
        ),
    }
    async with db_factory() as session:
        prefix = (
            await session.execute(select(APIKey.key_prefix).where(APIKey.id == key_id))
        ).scalar_one()
    return {
        "tag": tag,
        "admin": admin,
        "uploader": uploader,
        "projects": {k: str(p.id) for k, p in projects.items()},
        "runs": {k: str(v) for k, v in runs.items()},
        "services": services,
        "groups": groups,
        "prefix": prefix,
        "db": db_factory,
        "root": root,
    }


async def _add_service(world: dict[str, Any], group: str, name: str) -> uuid.UUID:
    from services import service_catalog as catalog

    async with world["db"]() as session:
        view = await catalog.create_service(
            session,
            world["root"],
            owner_group_id=world["groups"][group].id,
            name=name,
            owner_team=None,
            exposure="internet",
            environment="production",
            data_classification="unknown",
        )
        return view.service.id


async def _suggested(client: AsyncClient, world: dict[str, Any], service_id: Any) -> list[str]:
    answer = await client.get(_url(service_id), headers=_auth(world["admin"]))
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert body["total"] == len(body["items"])
    return [item["project_id"] for item in body["items"]]


async def test_both_sides_compare_after_nfkc_and_case_folding(
    client: AsyncClient, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv(SWITCH, "true")
    world = await _match_world(db_factory)
    ids = world["projects"]
    assert await _suggested(client, world, world["services"]["main"]) == [ids["child"], ids["own"]]
    # A service of the same name elsewhere changes nothing: the sibling's tree
    # and the other organization hold neither project.
    await _add_service(world, "sibling", f"pay-{world['tag']}")
    await _add_service(world, "other", f"pay-{world['tag']}")
    assert await _suggested(client, world, world["services"]["main"]) == [ids["child"], ids["own"]]


@pytest.mark.parametrize("form", ["ｐａｙ-{tag}", "PAY-{TAG}", " pay-{tag} "])
async def test_two_services_that_normalize_alike_get_neither_suggestion(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    form: str,
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv(SWITCH, "true")
    world = await _match_world(db_factory)
    ids = world["projects"]
    tag = world["tag"]
    # In the child group, whose tree holds only the child project.
    rival = await _add_service(world, "child", form.format(tag=tag, TAG=tag.upper()))
    assert await _suggested(client, world, world["services"]["main"]) == [ids["own"]]
    assert await _suggested(client, world, rival) == []
    # A second service in the owner group itself: now the own project too.
    await _add_service(world, "owner", f"pay-{tag}")
    assert await _suggested(client, world, world["services"]["main"]) == []


async def test_each_suggestion_names_its_unverified_source(
    client: AsyncClient, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv(SWITCH, "true")
    world = await _match_world(db_factory)
    answer = await client.get(_url(world["services"]["main"]), headers=_auth(world["admin"]))
    items = {item["project_id"]: item for item in answer.json()["items"]}
    own = items[world["projects"]["own"]]
    child = items[world["projects"]["child"]]
    assert own["run_id"] == world["runs"]["own"]
    assert own["api_key_prefix"] == world["prefix"]
    assert own["api_key_prefix"].startswith("tos_")
    assert own["uploaded_by_user_id"] == str(world["uploader"].id)
    assert child["run_id"] == world["runs"]["child"]
    assert child["api_key_prefix"] is None
    assert child["uploaded_by_user_id"] == str(world["uploader"].id)


async def test_the_source_fields_are_documented_as_unverified(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv(SWITCH, "true")
    document = (await client.get("/openapi.json")).json()
    props = document["components"]["schemas"]["ServiceLinkSuggestionOut"]["properties"]
    for name in ("api_key_prefix", "uploaded_by_user_id"):
        assert "not verified" in props[name]["description"].lower()
    assert "replay" in props["run_id"]["description"].lower()
