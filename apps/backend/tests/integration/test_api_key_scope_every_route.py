"""
Every route that takes an API key, called with keys of every scope, on projects
inside and outside the scope.

The routes come from the source (``tests/_key_routes.py``), not from a list
somebody keeps: a new route that looks up a key fails
``test_every_key_route_has_a_row_here`` until it has a row in ``KEY_ROUTES``
(it accepts keys, and the matrix below calls it) or in ``TOKEN_ONLY_ROUTES`` (a
key is only looked up to resolve ``?release=`` and the route itself answers
401).

The issuer is a super admin, who is also a group admin of an unrelated group
and a viewer of the subgroup. A team or project key acts in its own group (and,
with the group cascade on, its subgroups) with a role of its own; what the
issuer may do elsewhere, or is limited to by a membership, does not count.

    parent            inside, sibling
    parent > child    child
    elsewhere         outside      the issuer is its group admin
    stranger          far          nobody here is a member
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from core.api_key_auth import synthesize_api_key_principal
from core.authz import can_access_group, is_super_admin
from core.security import create_access_token
from models import APIKey, Membership, Project, SbomConformance, SecurityCheckRun, User
from models.auth import Group
from models.service import Service, ServiceProject
from services.security_check_access import (
    effective_project_role,
    key_meets_baseline_conditions,
)
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
)
from tests._key_routes import key_routes
from tests._security_check_upload import issue_key

pytestmark = pytest.mark.integration

_P = "/v1/projects/{project_id}"

#: route -> (in scope, out of scope). The state each project is in makes the
#: answer inside the scope one only a permitted caller gets: a record is stored
#: (201), a scan is already running (409), or the body is not a valid one (415,
#: 422).
KEY_ROUTES: dict[tuple[str, str], tuple[int, int]] = {
    ("GET", "/v1/scans/{scan_id}"): (200, 403),
    ("GET", "/v1/scans/{scan_id}/provenance"): (200, 403),
    ("GET", "/v1/security-check-runs/{run_id}"): (200, 404),
    ("GET", f"{_P}/gate-result"): (200, 404),
    ("GET", f"{_P}/gate-result/sarif"): (200, 404),
    ("GET", f"{_P}/scans/{{scan_id}}/conformance"): (200, 404),
    ("POST", "/v1/scans/{scan_id}/post-pr-comment"): (422, 404),
    ("POST", f"{_P}/deployments"): (201, 404),
    ("POST", f"{_P}/gate-verdicts"): (422, 404),
    ("POST", f"{_P}/sbom-ingest"): (409, 403),
    ("POST", f"{_P}/scans"): (409, 403),
    ("POST", f"{_P}/security-checks/sarif"): (415, 404),
}

#: A key resolves ``?release=`` here, and the route takes an access token only.
TOKEN_ONLY_ROUTES: set[tuple[str, str]] = {
    ("GET", f"{_P}/{tail}")
    for tail in (
        "compliance",
        "components",
        "components/export.csv",
        "dependency-graph",
        "licenses",
        "licenses/export.csv",
        "notice",
        "obligations",
        "overview",
        "reports/history",
        "sbom",
        "source-file",
        "source-match",
        "source-tree",
        "vex",
        "vulnerabilities",
        "vulnerabilities/export.csv",
        "vulnerabilities/upgrade-clusters",
    )
}

PROJECTS = ("inside", "sibling", "child", "outside", "far")
#: key -> the projects it reaches, with the group cascade on and off.
REACH: dict[str, tuple[set[str], set[str]]] = {
    "team": ({"inside", "sibling", "child"}, {"inside", "sibling"}),
    "project": ({"inside"}, {"inside"}),
    "org": (set(PROJECTS), set(PROJECTS)),
}

_SBOM = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}).encode()


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from core.ratelimit import limiter

    monkeypatch.setattr(limiter, "enabled", False)
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    # The fixed time every key check takes, which a matrix of calls has no use for.
    monkeypatch.setenv("API_KEY_VERIFICATION_MIN_DURATION_SECONDS", "0")
    for switch in ("SERVICES_ENABLED", "DEPLOYMENT_RECORDS_ENABLED", "GATE_VERDICTS_ENABLED"):
        monkeypatch.setenv(switch, "true")


def test_every_key_route_has_a_row_here() -> None:
    assert set(key_routes()) == set(KEY_ROUTES) | TOKEN_ONLY_ROUTES
    assert not set(KEY_ROUTES) & TOKEN_ONLY_ROUTES


@dataclass
class _World:
    issuer: User
    groups: dict[str, uuid.UUID]
    projects: dict[str, uuid.UUID]
    scans: dict[str, uuid.UUID]
    #: project -> a service its own group owns, linked to it
    services: dict[str, uuid.UUID]
    #: (scope, breadth) -> (key id, plaintext)
    keys: dict[tuple[str, str], tuple[uuid.UUID, str]]
    #: (scope, breadth, project) -> a run that key uploaded there
    runs: dict[tuple[str, str, str], uuid.UUID]


async def _service(session: AsyncSession, owner: Any, project_id: uuid.UUID) -> uuid.UUID:
    service = Service(
        organization_id=owner.organization_id,
        owner_group_id=owner.id,
        name=f"svc-{uuid.uuid4().hex[:8]}",
    )
    session.add(service)
    await session.flush()
    session.add(ServiceProject(service_id=service.id, project_id=project_id))
    await session.commit()
    return service.id


@pytest.fixture
async def world(db_factory: async_sessionmaker[Any]) -> _World:
    async with db_factory() as session:
        org = await make_organization(session)
        parent = await make_team(session, organization=org)
        child = await make_team(session, organization=org, parent=parent)
        elsewhere = await make_team(session, organization=org)
        stranger = await make_team(session, organization=org)
        issuer = await make_user(session, is_superuser=True)
        await make_membership(session, user=issuer, team=elsewhere, role="group_admin")
        await make_membership(session, user=issuer, team=child, role="viewer")
        groups = {"parent": parent, "child": child, "elsewhere": elsewhere, "stranger": stranger}
        projects: dict[str, uuid.UUID] = {}
        scans: dict[str, uuid.UUID] = {}
        services: dict[str, uuid.UUID] = {}
        for name, group in zip(PROJECTS, (parent, parent, child, elsewhere, stranger), strict=True):
            project = await make_project(session, team=group)
            done = await make_scan(session, project=project, kind="sbom", status="succeeded")
            session.add(
                SbomConformance(
                    scan_id=done.id,
                    project_id=project.id,
                    source_format="cyclonedx",
                    result="pass",
                    n_fail=0,
                    n_warn=0,
                    component_count=1,
                    purl_coverage_pct=100,
                    license_coverage_pct=100,
                    hash_coverage_pct=100,
                    checks=[],
                )
            )
            done.scan_metadata = {**(done.scan_metadata or {}), "release": "v1"}
            await session.commit()
            await make_scan(session, project=project, status="queued")
            projects[name], scans[name] = project.id, done.id
            services[name] = await _service(session, group, project.id)

    keys: dict[tuple[str, str], tuple[uuid.UUID, str]] = {}
    for scope in REACH:
        for breadth in ("read_write", "read_only"):
            keys[scope, breadth] = await issue_key(
                db_factory,
                issuer=issuer,
                scope=scope,
                team_id=groups["parent"].id,
                project_id=projects["inside"],
                breadth=breadth,
            )
    runs: dict[tuple[str, str, str], uuid.UUID] = {}
    async with db_factory() as session:
        for (scope, breadth), (key_id, _) in keys.items():
            for name, project_id in projects.items():
                run_id = uuid.uuid4()
                session.add(
                    SecurityCheckRun(
                        id=run_id,
                        project_id=project_id,
                        check_type="sast",
                        source="sarif_upload",
                        processing_status="queued",
                        baseline_ineligible_reasons=[],
                        document_sha256="0" * 64,
                        document_bytes=1,
                        ingest_task_id=str(uuid.uuid4()),
                        api_key_id=key_id,
                    )
                )
                runs[scope, breadth, name] = run_id
        await session.commit()
    return _World(
        issuer=issuer,
        groups={name: group.id for name, group in groups.items()},
        projects=projects,
        scans=scans,
        services=services,
        keys=keys,
        runs=runs,
    )


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _deployment(service_id: uuid.UUID) -> dict[str, str]:
    return {
        "service_id": str(service_id),
        "environment": "non_production",
        "release_label": "v1",
    }


async def _call(
    client: AsyncClient,
    world: _World,
    route: tuple[str, str],
    *,
    scope: str,
    breadth: str,
    project: str,
    **extra: Any,
) -> Response:
    method, template = route
    path = template.format(
        project_id=world.projects[project],
        scan_id=world.scans[project],
        run_id=world.runs[scope, breadth, project],
    )
    if method == "POST":
        if path.endswith("sbom-ingest"):
            extra["files"] = {"sbom": ("b.cdx.json", _SBOM, "application/vnd.cyclonedx+json")}
        elif path.endswith("/scans"):
            extra["json"] = {"kind": "source"}
        elif path.endswith("post-pr-comment"):
            extra["json"] = {"repo_full_name": "acme/app", "pr_number": 1, "dry_run": False}
        elif path.endswith("/deployments"):
            extra["json"] = _deployment(world.services[project])
        else:
            extra["json"] = {}
    _, plaintext = world.keys[scope, breadth]
    return await client.request(
        method, path, headers={"Authorization": f"Bearer {plaintext}"}, **extra
    )


@pytest.mark.parametrize("cascade", [True, False], ids=["cascade", "flat"])
@pytest.mark.parametrize("scope", sorted(REACH))
async def test_a_key_acts_inside_its_scope_and_nowhere_else(
    client: AsyncClient,
    world: _World,
    monkeypatch: pytest.MonkeyPatch,
    scope: str,
    cascade: bool,
) -> None:
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", str(cascade).lower())
    reach = REACH[scope][0 if cascade else 1]
    for breadth in ("read_write", "read_only"):
        observed, expected = {}, {}
        for route, (allowed, denied) in KEY_ROUTES.items():
            for project in PROJECTS:
                response = await _call(
                    client, world, route, scope=scope, breadth=breadth, project=project
                )
                cell = (*route, project)
                observed[cell] = response.status_code
                expected[cell] = allowed if project in reach else denied
                if breadth == "read_only" and route[0] == "POST":
                    expected[cell] = 403
        assert observed == expected


async def test_out_of_scope_reads_answer_like_an_unknown_id(
    client: AsyncClient, world: _World
) -> None:
    """Where the answer is a 404, it is the 404 of an id that does not exist."""
    nowhere = replace(
        world,
        projects=dict.fromkeys(PROJECTS, uuid.uuid4()),
        scans=dict.fromkeys(PROJECTS, uuid.uuid4()),
        runs={key: uuid.uuid4() for key in world.runs},
    )

    def shape(response: Response, w: _World) -> tuple[int, str]:
        text = response.text
        for ids in (w.projects, w.scans, w.runs):
            for value in ids.values():  # type: ignore[attr-defined]
                text = text.replace(str(value), "<id>")
        return response.status_code, text

    for route, (_, denied) in KEY_ROUTES.items():
        if denied != 404:
            continue
        for scope in ("team", "project"):
            ask = {"scope": scope, "breadth": "read_write", "project": "far"}
            hidden = shape(await _call(client, world, route, **ask), world)
            missing = shape(await _call(client, nowhere, route, **ask), nowhere)
            assert hidden == missing, route


async def test_token_only_routes_answer_no_key(client: AsyncClient, world: _World) -> None:
    """No key gets an answer from these. Some resolve ``?release=`` first; a
    label outside the key's scope is then the same 404 as one nobody used."""
    observed, expected = {}, {}
    for route in TOKEN_ONLY_ROUTES:
        for scope, (reach, _) in REACH.items():
            answers = {}
            for project in PROJECTS:
                for label in ("v1", "unused"):
                    response = await _call(
                        client,
                        world,
                        route,
                        scope=scope,
                        breadth="read_write",
                        project=project,
                        params={"release": label, "path": "a"},
                    )
                    answers[project, label] = response.status_code
            unresolved = answers["inside", "unused"]
            assert unresolved in (401, 404), route
            for (project, label), status in answers.items():
                cell = (*route, scope, project, label)
                observed[cell] = status
                expected[cell] = 401 if project in reach and label == "v1" else unresolved
    assert observed == expected


async def test_a_service_of_a_group_above_takes_reports_from_that_groups_keys(
    client: AsyncClient, world: _World, db_factory: async_sessionmaker[Any]
) -> None:
    """The parent group owns the service and the child's project is linked to
    it. A key of the child does not see the service, as a member of the child
    does not; a key of the parent and an org key do."""
    async with db_factory() as session:
        parent = await session.get(Group, world.groups["parent"])
        child = await session.get(Group, world.groups["child"])
        service_id = await _service(session, parent, world.projects["child"])
        member = await make_user(session)
        await make_membership(session, user=member, team=child, role="developer")
    tokens = {"member of the child": create_access_token(subject=str(member.id))}
    for name, scope, group in (
        ("team key of the child", "team", "child"),
        ("project key", "project", "child"),
        ("team key of the parent", "team", "parent"),
        ("org key", "org", "parent"),
    ):
        _, tokens[name] = await issue_key(
            db_factory,
            issuer=world.issuer,
            scope=scope,
            team_id=world.groups[group],
            project_id=world.projects["child"],
        )
    observed = {}
    for name, token in tokens.items():
        response = await client.post(
            f"/v1/projects/{world.projects['child']}/deployments",
            json=_deployment(service_id),
            headers={"Authorization": f"Bearer {token}"},
        )
        observed[name] = response.status_code
    assert observed == {
        "member of the child": 404,
        "team key of the child": 404,
        "project key": 404,
        "team key of the parent": 201,
        "org key": 201,
    }


async def _principal(db_factory: async_sessionmaker[Any], key_id: uuid.UUID) -> Any:
    async with db_factory() as session:
        return await synthesize_api_key_principal(session, await session.get(APIKey, key_id))


@pytest.mark.parametrize(
    ("scope", "breadth", "role"),
    [
        ("team", "read_write", "group_admin"),
        ("project", "read_write", "group_admin"),
        ("team", "read_only", "viewer"),
        ("project", "read_only", "viewer"),
        ("org", "read_write", "super_admin"),
        ("org", "read_only", "super_admin"),
    ],
)
async def test_the_role_a_key_of_a_super_admin_holds(
    db_factory: async_sessionmaker[Any], world: _World, scope: str, breadth: str, role: str
) -> None:
    principal = await _principal(db_factory, world.keys[scope, breadth][0])
    assert principal.role == role
    assert is_super_admin(principal) is (scope == "org")
    async with db_factory() as session:
        for group, inside in (
            ("parent", True),
            ("child", True),
            ("elsewhere", False),
            ("stranger", False),
        ):
            reached = inside or scope == "org"
            group_id = world.groups[group]
            assert await can_access_group(session, principal, group_id) is reached, group
            assert await effective_project_role(session, principal, group_id) == (
                role if reached else None
            ), group


async def test_a_key_follows_its_issuer(db_factory: async_sessionmaker[Any], world: _World) -> None:
    """Once the issuer is no longer a super admin the memberships decide, as
    for any issuer; the key keeps nothing of the role it held."""
    async with db_factory() as session:
        await session.execute(
            update(User).where(User.id == world.issuer.id).values(is_superuser=False)
        )
        await session.commit()
    key_id = world.keys["team", "read_write"][0]
    principal = await _principal(db_factory, key_id)
    assert (principal.team_ids, principal.api_key_roles) == ([], None)
    async with db_factory() as session:
        session.add(
            Membership(user_id=world.issuer.id, group_id=world.groups["parent"], role="developer")
        )
        await session.commit()
        principal = await _principal(db_factory, key_id)
        role = await effective_project_role(session, principal, world.groups["parent"])
    assert role == "developer"


async def test_a_project_key_follows_its_project_to_another_group(
    db_factory: async_sessionmaker[Any], world: _World
) -> None:
    async with db_factory() as session:
        await session.execute(
            update(Project)
            .where(Project.id == world.projects["inside"])
            .values(group_id=world.groups["stranger"])
        )
        await session.commit()
    principal = await _principal(db_factory, world.keys["project", "read_write"][0])
    assert principal.team_roles == {world.groups["stranger"]: "group_admin"}


async def test_a_scoped_key_can_still_be_a_baseline_key(
    db_factory: async_sessionmaker[Any], world: _World
) -> None:
    """A person's key needs the group admin role on the project for that."""
    async with db_factory() as session:
        for scope in ("team", "project"):
            key = await session.get(APIKey, world.keys[scope, "read_write"][0])
            for name in ("inside", "far"):
                project = await session.get(Project, world.projects[name])
                assert await key_meets_baseline_conditions(session, key, project) is (
                    name == "inside"
                )


async def test_on_the_public_demo_the_role_stays_with_the_demo_groups(
    db_factory: async_sessionmaker[Any], world: _World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DEMO_READ_ONLY", "true")
    principal = await _principal(db_factory, world.keys["team", "read_write"][0])
    assert (principal.team_ids, principal.api_key_roles) == ([], None)
    assert not is_super_admin(principal)
